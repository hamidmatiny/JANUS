/* holdout control: no cryptography at all (static, stripped). Counts lines on stdin. */
#include <stdio.h>
int main(void) { int c, n = 0; while ((c = getchar()) != EOF) n += (c == '\n'); printf("%d\n", n); return 0; }
