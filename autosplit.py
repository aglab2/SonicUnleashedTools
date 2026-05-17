import cv2
import socket
import time

S_TO_NS = 1000000000

class DebounceSplitter:
    def __init__(self):
        self._livesplit = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._livesplit.connect(("localhost", 16834))
        self._silent_deadline = time.monotonic_ns()
        self._game_time_paused = False

    def _split(self):
        self._livesplit.send(b"split\r\n")

    def _pause_igt(self):
        self._livesplit.send(b"pausegametime\r\n")

    def _unpause_igt(self):
        self._livesplit.send(b"unpausegametime\r\n")

    def trigger(self, debounce_time):
        now = time.monotonic_ns()
        deadline = self._silent_deadline
        self._silent_deadline = time.monotonic_ns() + debounce_time * S_TO_NS

        if now > deadline:
            print("Splitting")
            self._split()
            return True
        else:
            dt = deadline - now
            print(f"Debounced for {int(dt / S_TO_NS)} seconds")
            return False
    
    def set_game_time(self, paused):
        if self._game_time_paused != paused:
            if paused:
                self._pause_igt()
            else:
                self._unpause_igt()

        self._game_time_paused = paused

splitter = DebounceSplitter()
loadingFrame = cv2.imread("./img/loading.png")
buttonFrame = cv2.imread("./img/button.png")

cap = cv2.VideoCapture(2)
cap.set(cv2.CAP_PROP_FRAME_WIDTH, 1280)
cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 720)

if not cap.isOpened():
    print("ERROR! Unable to open camera")
    exit(-1)

success = True
accept_black_screen = True
while success:
    success, frame = cap.read()
    frameLoadingPart = frame[270:270+160, 560:560+160, :]
    loadingNorm = cv2.norm(frameLoadingPart, loadingFrame)
    #cv2.imshow('frame', frameLoadingPart)

    loading = loadingNorm < 8500.
    if loading:
        print("Loading detected!")
        splitter.trigger(10)
        accept_black_screen = True

    splitter.set_game_time(loading)
    
    if accept_black_screen and cv2.norm(frame) < 800.:
        print("Black screen detected!")
        if splitter.trigger(30):
            accept_black_screen = False

    if cv2.waitKey(5) >= 0:
        break
