int printf(const char *, ...);
int add(int a, int b) { return a + b; }
int main(void) {
    int x = add(2, 3);
    printf("hello %d\n", x);
    return 0;
}
