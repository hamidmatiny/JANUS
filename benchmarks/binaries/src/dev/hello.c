/* dev control: no cryptography at all (dynamic). */
#include <stdio.h>
int main(int argc, char **argv) { printf("hello %d %s\n", argc, argc > 1 ? argv[1] : "world"); return 0; }
