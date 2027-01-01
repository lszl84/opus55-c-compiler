#if !defined(__PYCC_STDDEF_H) || defined(__need_size_t) || defined(__need_ptrdiff_t) || defined(__need_wchar_t) || defined(__need_NULL) || defined(__need_wint_t) || defined(__need_max_align_t)
#if !defined(__need_size_t) && !defined(__need_ptrdiff_t) && !defined(__need_wchar_t) && !defined(__need_NULL) && !defined(__need_wint_t) && !defined(__need_max_align_t)
#define __PYCC_STDDEF_H
#define __need_size_t
#define __need_ptrdiff_t
#define __need_wchar_t
#define __need_NULL
#define __need_max_align_t
#define __need_offsetof
#endif
#if defined(__need_size_t) && !defined(_SIZE_T)
#define _SIZE_T
typedef __SIZE_TYPE__ size_t;
#endif
#undef __need_size_t
#if defined(__need_ptrdiff_t) && !defined(_PTRDIFF_T)
#define _PTRDIFF_T
typedef __PTRDIFF_TYPE__ ptrdiff_t;
#endif
#undef __need_ptrdiff_t
#if defined(__need_wchar_t) && !defined(_WCHAR_T)
#define _WCHAR_T
typedef __WCHAR_TYPE__ wchar_t;
#endif
#undef __need_wchar_t
#if defined(__need_wint_t) && !defined(_WINT_T)
#define _WINT_T
typedef __WINT_TYPE__ wint_t;
#endif
#undef __need_wint_t
#if defined(__need_NULL)
#undef NULL
#define NULL ((void*)0)
#endif
#undef __need_NULL
#if defined(__need_max_align_t) && !defined(__PYCC_MAX_ALIGN_T)
#define __PYCC_MAX_ALIGN_T
typedef long double max_align_t;
#endif
#undef __need_max_align_t
#if defined(__need_offsetof)
#undef offsetof
#define offsetof(t, m) __builtin_offsetof(t, m)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
typedef typeof(nullptr) nullptr_t;
#define unreachable() __builtin_unreachable()
#endif
#endif
#undef __need_offsetof
#endif
