struct P { int a, b; };
extern void use(void *);
int __stdargs fs(int a, short b, char *c) { int buf[4]; struct P p; buf[0] = a; p.a = b; use(buf); use(&p); return buf[1] + *c; }
int __regargs fr(int a, char *c) { return a + *c; }
int __asm fa(register __d1 int a, register __a2 char *c) { return a + *c; }
double fd(double x, float y) { return x * y; }
struct P *fp(struct P *p) { return p; }
static unsigned char sfun(unsigned char x) { volatile int v = x; return v; }
int callit(void) { return sfun(3); }
