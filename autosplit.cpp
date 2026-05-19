#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <sys/fcntl.h>
#include <sys/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <fstream>
#include <string_view>
#include <optional>

// MARK: Procfs

static pid_t searchProcess()
{
	DIR *dir = opendir("/proc");
	pid_t result = 0;
	while (auto entry = readdir(dir)) {
		const char *name = entry->d_name;
		if (name[0] == '.')
			continue;

		pid_t pid = atoi(name);
		if (!pid)
			continue;

		char commPath[100];
		sprintf(commPath, "/proc/%d/comm", pid);
		char comm[32];

		int fd = open(commPath, O_RDONLY);
		if (fd < 0)
			continue;

		ssize_t sz = read(fd, comm, sizeof(comm));
		close(fd);

		if (sz <= 1)
			continue;

		std::string_view commSV{comm, (size_t)sz - 1};
		static std::string_view searchCommSV = "dolphin-emu";
		if (commSV != searchCommSV)
			continue;

		printf("Discovered process %d\n", pid);
		result = pid;
		break;
	}
	closedir(dir);

	return result;
}

enum class ScanResult
{
	DEAD,
	OK,
	RETRY,
};

static bool readProcessMemory(pid_t pid, void *remotePtr, void *localPtr, size_t sz)
{
	struct iovec lvec[] = {{
		.iov_base = localPtr,
		.iov_len = sz,
	}};
	struct iovec rvec[] = {{
		.iov_base = remotePtr,
		.iov_len = sz,
	}};

	return (ssize_t)sz == process_vm_readv(pid, lvec, 1, rvec, 1, 0);
}

struct FlowAction
{
	const void* in;
	void* out;
	size_t sz;
};

template<size_t Size>
static bool readProcessMemory(pid_t pid, const FlowAction (&actions)[Size])
{
	struct iovec lvecs[Size] = {};
	struct iovec rvecs[Size] = {};
	ssize_t totalSize = 0;

	for (size_t i = 0; i < Size; i++)
	{
		const FlowAction& action = actions[i];

		lvecs[i].iov_base = (void*) action.out;
		lvecs[i].iov_len  = action.sz;
		rvecs[i].iov_base = (void*) action.in;
		rvecs[i].iov_len  = action.sz;
		totalSize += action.sz;
	}

	ssize_t sz = process_vm_readv(pid, lvecs, Size, rvecs, Size, 0);
	return sz == totalSize;
}

template<typename T>
static std::optional<T> readProcessStruct(pid_t pid, void* remotePtr)
	requires std::is_standard_layout<T>::value && std::is_trivially_default_constructible<T>::value
{
	T ram;
	bool ok = readProcessMemory(pid, remotePtr, &ram, sizeof(ram));
	if (ok)
		return ram;
	else
		return std::nullopt;
}

// MARK: Magic

// Taken from https://github.com/aldelaro5/dolphin-memory-engine/blob/62034ff7f8ada750eeaba330e98930241a82ba9b/Source/DolphinProcess/IDolphinProcess.h#L63
constexpr uint32_t SYSTEM_INFO_OFFSET{0x00000018};
struct SystemInfo
{
  uint8_t discMagicWordWii[4];
  uint8_t discMagicWordGC[4];
  uint8_t bootCode[4];
  uint8_t version[4];
  uint32_t physicalMemorySize;

  bool isNull() const
  {
    return !(discMagicWordWii[0] || discMagicWordWii[1] || discMagicWordWii[2] ||
             discMagicWordWii[3] || discMagicWordGC[0] || discMagicWordGC[1] ||
             discMagicWordGC[2] || discMagicWordGC[3] || bootCode[0] || bootCode[1] ||
             bootCode[2] || bootCode[3] || version[0] || version[1] || version[2] || version[3]);
  }

  bool isDiscMagicWordWiiKnown() const
  {
    // Only known value is 0x5D1C9EA3 (Nintendo Wii Disc).
    return discMagicWordWii[0] == 0x5D && discMagicWordWii[1] == 0x1C &&
           discMagicWordWii[2] == 0x9E && discMagicWordWii[3] == 0xA3;
  }

  bool isDiscMagicWordGCKnown() const
  {
    // Only known value is 0xC2339F3D (Nintendo GameCube Disc).
    return discMagicWordGC[0] == 0xC2 && discMagicWordGC[1] == 0x33 && discMagicWordGC[2] == 0x9F &&
           discMagicWordGC[3] == 0x3D;
  }

  bool isBootCodeKnown() const
  {
    // Only known values are:
    // - 0x0D15EA5E (normal boot)
    // - 0xE5207C22 (booted from jtag)
    return (bootCode[0] == 0x0D && bootCode[1] == 0x15 && bootCode[2] == 0xEA &&
            bootCode[3] == 0x5E) ||
           (bootCode[0] == 0xE5 && bootCode[1] == 0x20 && bootCode[2] == 0x7C &&
            bootCode[3] == 0x22);
  }
};

static ScanResult scanProcessRAM(pid_t pid, uint64_t& ramPtrBase)
{
	char mapPath[100];
	sprintf(mapPath, "/proc/%d/maps", pid);

	std::ifstream file(mapPath);
	if (!file.is_open()) {
		return ScanResult::DEAD;
	}

	std::string line;
	std::string needle = "/shm/dolphin-emu";
	while (std::getline(file, line)) {
		// 7feb9be00000-7feb9de00000 rw-s 00000000 00:62 2                          /dev/shm/dolphin-emu.13 (deleted)
		if (line.find(needle) == std::string::npos)
			continue;

		auto dash = line.find('-');
		if (dash == std::string::npos)
			continue;
		auto space = line.find(' ');
		if (space == std::string::npos)
			continue;

		std::string_view lineSV{line};
		std::string_view perms = lineSV.substr(space + 1, 4); // rw-p
		if (perms.length() != 4)
			continue;

		if ('w' != perms[1])
			continue;

		std::string startStr = line.substr(0, dash); // 55a832538000
		uint64_t start = strtoul(startStr.c_str(), nullptr, 16);
		std::string endStr = line.substr(dash + 1, space - dash);
		uint64_t end   = strtoul(endStr  .c_str(), nullptr, 16);
		// TODO: Verify the region size
		(void) end;

		auto info = readProcessStruct<SystemInfo>(pid, (void*) (start + SYSTEM_INFO_OFFSET));
		if (!info)
			continue;

		if (info->isDiscMagicWordWiiKnown() && info->isBootCodeKnown())
			ramPtrBase = start;

		return ScanResult::OK;
	}

	return ScanResult::RETRY;
}

// MARK: Times conversion

struct Millis
{
	uint64_t val;

	float time() { return val / 1000.f; }
};

constexpr size_t TimesLen = 8;
struct Times
{
	float times[TimesLen];

	Millis sum() const;
};

Millis Times::sum() const
{
	size_t diffsCount = 0;
	float diffs[TimesLen];
	for (size_t i = 0; i < TimesLen; i++)
	{
		float currTime = times[i];
		if (!currTime)
			break;

		if (0 == i)
		{
			diffs[diffsCount++] = currTime;
		}
		else
		{
			float prevTime = times[i - 1];
			diffs[diffsCount++] = currTime - prevTime;
		}
	}

	Millis millis{};
	for (size_t i = 0; i < diffsCount; i++)
	{
		millis.val += (uint64_t) (diffs[i] * 1000.f);
	}

	return millis;
}

// MARK: Game state

#define FRAME_STATE_FIELDS \
	FIELD(bool , inLevel	, 0x76259B) \
	FIELD(float, now		, 0x762588) \
	FIELD(Times, checkpoints, 0x7627B0)

struct GameState
{
#define FIELD(type, name, _3) type name;
	FRAME_STATE_FIELDS
#undef FIELD
};

static void bswap(void* _at)
{
#define at (*(uint32_t*) _at)
	at = __builtin_bswap32(at);
#undef at
}

static std::optional<GameState> readFrameState(uint8_t* base, pid_t pid)
{
	GameState state;

	FlowAction actions[] = {
#define FIELD(_1, name, off) { .in = base + off, .out = &state.name, .sz = sizeof(state.name) },
	FRAME_STATE_FIELDS
#undef FIELD
	};

	bool ok = readProcessMemory(pid, actions);
	if (!ok)
		return std::nullopt;

	bswap(&state.now);
	for (auto& time : state.checkpoints.times)
	{
		bswap(&time);
	}

	return state;
}

struct LiveSplit
{
public:
	enum TimerPhase
	{
		UNKNOWN,
		NOT_RUNNING,
		RUNNING,
		ENDED,
		PAUSED,
	};

	LiveSplit();
	~LiveSplit();

	void alwaysPauseGameTime() const;
	void pauseGameTime() const;
	void unpauseGameTime() const;
	void split() const;
	void reset() const;
	void start() const;
	void setGameTime(float) const;
	std::string splitName() const;
	int splitIndex() const;
	TimerPhase currentTimerPhase() const;

#define LIVESPLIT_FRAME_CSTR(str) str "\r\n"

private:
	void send(const char* val, size_t size) const;
	void send(std::string_view) const;

	std::string recv() const;

	int fd_;
};

// MARK: LiveSplit server

LiveSplit::LiveSplit()
: fd_(socket(AF_INET, SOCK_STREAM, 0))
{
	const struct timeval tv
	{
		.tv_sec = 10,
		.tv_usec = 0,
	};

	setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, (const void*)&tv, sizeof(tv)); 
	setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, (const void*)&tv, sizeof(tv));

	struct sockaddr_in sa
	{
		.sin_family = AF_INET,
		.sin_port   = htons(16834),
		.sin_addr   = { htonl(INADDR_LOOPBACK) },
		.sin_zero = {},
	};

	int err = connect(fd_, (struct sockaddr*) &sa, sizeof(sa));
	if (err)
	{
		fprintf(stderr, "Failed to connect to LiveSplit: %s[%d]\n", strerror(errno), errno);
		exit(1);
	}

	printf("Connected to LiveSplit!\n");
}

LiveSplit::~LiveSplit()
{
	close(fd_);
}

void LiveSplit::send(const char* val, size_t size) const
{
	if ((ssize_t)size != ::send(fd_, val, size, 0))
	{
		fprintf(stderr, "Failed to send event '%.*s' to LiveSplit: %s[%d]\n", (int) size, val, strerror(errno), errno);
		exit(1);
	}
}

void LiveSplit::send(std::string_view str) const
{
	send(str.data(), str.length());
}

std::string LiveSplit::recv() const
{
	const int BufSize = 128;
	std::string result;
	result.resize(BufSize);
	size_t readAmount = 0;

	// TODO: This breaks framing because we should read literally until \r\n but it is fine as is
	while(result.find("\r\n") == std::string::npos)
	{
		result.resize(readAmount + BufSize);
		ssize_t amount = ::recv(fd_, result.data() + readAmount, BufSize, 0);
		if (amount <= 0)
		{
			fprintf(stderr, "Failed to recv message '%.*s' from LiveSplit: %s[%d]\n", (int) readAmount, result.data(), strerror(errno), errno);
			exit(1);
		}

		readAmount += amount;
	}

	result.resize(readAmount - 2 /*remove /r/n*/);
	return result;
}

void LiveSplit::alwaysPauseGameTime() const
{
	send(LIVESPLIT_FRAME_CSTR("alwayspausegametime"));
}

void LiveSplit::pauseGameTime() const
{
	send(LIVESPLIT_FRAME_CSTR("pausegametime"));
}

void LiveSplit::unpauseGameTime() const
{
	send(LIVESPLIT_FRAME_CSTR("unpausegametime"));
}

void LiveSplit::split() const
{
	send(LIVESPLIT_FRAME_CSTR("split"));
}

void LiveSplit::reset() const
{
	send(LIVESPLIT_FRAME_CSTR("reset"));
}

void LiveSplit::start() const
{
	send(LIVESPLIT_FRAME_CSTR("starttimer"));
}

void LiveSplit::setGameTime(float time) const
{
	char line[64];
	size_t sz = sprintf(line, "setgametime %.3f\r\n", time);
	send(line, sz);
}

std::string LiveSplit::splitName() const
{
	send(LIVESPLIT_FRAME_CSTR("getcurrentsplitname"));
	return recv();
}

int LiveSplit::splitIndex() const
{
	send(LIVESPLIT_FRAME_CSTR("getsplitindex"));
	auto name = recv();
	return std::atoi(name.c_str());
}

auto LiveSplit::currentTimerPhase() const -> TimerPhase
{
	send(LIVESPLIT_FRAME_CSTR("getcurrenttimerphase"));
	auto name = recv();

	if (name == "NotRunning")
		return TimerPhase::NOT_RUNNING;
	if (name == "Running")
		return TimerPhase::RUNNING;
	if (name == "Ended")
		return TimerPhase::ENDED;
	if (name == "Paused")
		return TimerPhase::PAUSED;
	
	return TimerPhase::UNKNOWN;
}

// MARK: Driver

struct TimeInfo
{
	Millis checks;
	Millis now;

	bool lookOk() const
	{
		const int margin = 100;
		if (0 == checks.val || 0 == now.val)
			return false;

		if (checks.val > now.val)
			return checks.val - now.val < margin;
		else
			return now.val - checks.val < margin;
	}
};

template<typename T, size_t Size>
	requires std::copyable<T>
		  && std::is_trivially_constructible<T>::value
struct Ringbuf
{
public:
	Ringbuf() = default;

	void push(T val)
	{ buf_[(cursor_++) % Size] = val; }
	T back()
	{ return buf_[(cursor_) % Size]; }

private:
	size_t cursor_ = 0;
	std::array<T, Size> buf_;
};

struct Driver
{
public:
	Driver()
	{
		ls_.alwaysPauseGameTime();
	}

	void reset();
	void consume(const GameState&);

private:
	void setGameTimeForce(float time);
	void setGameTimeCached(float time);

	void correlate(const GameState&);

	LiveSplit ls_;

	Millis igtOffset_;
	Ringbuf<TimeInfo, 64> checks_;
	float lastReportedTime_;

	GameState prev_;
};

void Driver::reset()
{
	igtOffset_ = {};
	prev_ = {};
}

void Driver::consume(const GameState& state)
{
	correlate(state);
	prev_ = state;
}

void Driver::setGameTimeForce(float time)
{
	ls_.setGameTime(time);
	lastReportedTime_ = time;
}

void Driver::setGameTimeCached(float time)
{
	if (lastReportedTime_ != time)
		setGameTimeForce(time);
}


void Driver::correlate(const GameState& curr)
{
	Millis prevCheck = prev_.checkpoints.sum();
	Millis currCheck = curr .checkpoints.sum();

	TimeInfo ti{ currCheck, Millis{ (uint64_t) (curr.now * 1000) } };
	checks_.push(ti);

	bool levelSwitch              = prev_.inLevel ^ curr.inLevel;
	bool timeAbnormalChangeChecks = prevCheck.val > currCheck.val;
	bool timeAbnormalChangeNow    = prev_.now > curr.now;
	if (levelSwitch || timeAbnormalChangeChecks || timeAbnormalChangeNow)
	{
		// printf("%d now=%.3f check=%.3f checkPrev=%.3f\n", curr.inLevel, curr.now, currCheck.time(), checks_.back().time());
	}

	if (!prev_.inLevel && curr.inLevel)
	{
		if (ls_.splitIndex() <= 0)
		{
			printf("IGT offsets is reset\n");
			igtOffset_ = {};
			setGameTimeForce(0);
		}
	}

	if (prev_.inLevel && !curr.inLevel)
	{
		int splitIndex = ls_.splitIndex();
		if (splitIndex >= 0)
		{
			TimeInfo levelTime = checks_.back();

			if (levelTime.lookOk())
			{
				// printf("Time looks ok: %.3f ~ %.3f\n", levelTime.checks.time(), levelTime.now.time());
				auto name = ls_.splitName();
				uint64_t time = levelTime.checks.val;

				{
					uint64_t millis = time % 1000;
					uint64_t totalSeconds = time / 1000;
					uint64_t seconds = totalSeconds % 60;
					uint64_t totalMinutes = totalSeconds / 60;
					uint64_t minutes = totalMinutes;
					printf("%s - %lu'%02lu''%03lu\n", name.c_str(), minutes, seconds, millis);
				}

				igtOffset_.val += levelTime.checks.val;
				setGameTimeForce(igtOffset_.time());
				ls_.split();

				if (LiveSplit::TimerPhase::ENDED == ls_.currentTimerPhase())
				{
					uint64_t millis = igtOffset_.val % 1000;
					uint64_t totalSeconds = igtOffset_.val / 1000;
					uint64_t seconds = totalSeconds % 60;
					uint64_t totalMinutes = totalSeconds / 60;
					uint64_t minutes = totalMinutes;
					printf("%lu'%02lu''%03lu\n", minutes, seconds, millis);
				}
			}
			else
			{
				printf("Reset: %.3f ~ %.3f\n", levelTime.checks.time(), levelTime.now.time());
				ls_.reset();
				if (0 == splitIndex)
					ls_.start();

				igtOffset_ = {};
			}
		}
		else
		{
			igtOffset_ = {};
		}
	}
	else
	{
		float now = curr.inLevel ? curr.now : 0;
		setGameTimeCached(igtOffset_.time() + now);
	}
}

static void msleep(int ms)
{
	usleep(1000 * ms);
}

int main()
{
	int msToWait = 15;

	pid_t pid = 0;
	uint8_t* base = nullptr;
	Driver autosplit;

	for (;; msleep(msToWait))
	{
		msToWait = 15;

		if (!pid)
		{
			pid = searchProcess();
			base = 0;
		}

		if (!pid)
		{
			msToWait = 1000; continue;
		}

		if (!base)
		{
			uint64_t ramBasePtr = 0;
			switch (scanProcessRAM(pid, ramBasePtr))
			{
			case ScanResult::DEAD:
				printf("Process has died...\n");
				pid = 0;
				msToWait = 1000; continue;

			case ScanResult::OK:
				base = (uint8_t*) ramBasePtr;
				printf("Base was found at %p\n", base);
				autosplit.reset();
				break;

			case ScanResult::RETRY:
				break;
			}
		}

		if (!base)
		{
			msToWait = 1000; continue;
		}

		auto state = readFrameState(base, pid);
		if (!state)
		{
			printf("Failed to read the state, retrying\n");
			pid = 0;
			msToWait = 1000; continue;
		}

		autosplit.consume(*state);
	}

	return 0;
}
