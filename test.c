#include <stdio.h>

int main()
{
	unsigned val = 0x43285FA9;
	printf("%.3f\n", *(float*)&val);
	return 0;
}
