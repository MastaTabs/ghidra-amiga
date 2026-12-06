typedef unsigned char UB; 
struct S { char c; signed char sc; unsigned char uc; short s; unsigned short us; int i; unsigned int ui; long l; unsigned long ul; float f; double d; long double ld; void *vp; char *cp; int a[3]; struct S *next; int (*fp)(int); unsigned bf:3; int bs:5; UB t; enum E { E0, E1 = 5 } e; union U { int x; char y; } u; char *pa[2]; char (*ap)[4]; };
struct S gs;
static int st = 4;
int gi = 1;
int f(int p, char *q) { int loc = p; static int sl; struct S *ps = &gs; sl += loc + *q + ps->i; { int inner = sl; gi += inner; } return sl; }
