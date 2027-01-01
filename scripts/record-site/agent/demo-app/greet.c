#include <stdio.h>

/* demo-app: the small program the scripted agent builds and tests. */
int main(int argc, char **argv) {
    const char *who = argc > 1 ? argv[1] : "world";
    printf("hello, %s\n", who);
    return 0;
}
