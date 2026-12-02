// A 32-bit Windows DLL for the integration tests in idalib/tests. It has named
// exports, a forwarded export, imports by name and by ordinal, string literals,
// a global that an instruction reads by offset, a stack argument, and
// instructions with fs and ds segment prefixes. It needs no C runtime.
//
// Build in an empty directory (clang, lld-link and llvm-dlltool from LLVM 18):
//   llvm-dlltool -m i386 -k -d sample_kernel32.def -l kernel32.lib
//   llvm-dlltool -m i386 -k -d sample_ws2_32.def -l ws2_32.lib
//   clang --target=i686-pc-windows-msvc -O1 -fno-builtin -fno-stack-protector \
//     -c sample_dll.c -o sample_dll.obj
//   lld-link /dll /nodefaultlib /brepro /entry:DllMain /base:0x10000000 \
//     /export:Install,@1 /export:ServiceMain,@2 /export:Rest=KERNEL32.Sleep,@3 \
//     /out:sample.dll sample_dll.obj kernel32.lib ws2_32.lib

typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;

__declspec(dllimport) void __stdcall Sleep(DWORD ms);
__declspec(dllimport) HANDLE __stdcall CreateMutexA(void *attributes, BOOL owner, const char *name);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE handle);

// imported from ws2_32.dll by ordinal only
__declspec(dllimport) int __stdcall socket(int af, int type, int protocol);
__declspec(dllimport) int __stdcall closesocket(int s);

volatile char sample_flag = 1;

// mov eax, ecx / mov ecx, [esp+4] / mov dl, [ecx] / mov [eax], dl / retn 4
__declspec(naked) void copy_byte(void) {
    __asm__ volatile(
        "movl %ecx, %eax\n"
        "movl 4(%esp), %ecx\n"
        "movb (%ecx), %dl\n"
        "movb %dl, (%eax)\n"
        "retl $4\n");
}

// mov eax, fs:30h / mov bl, [eax+2] / mov eax, ds:[eax+10h] / ret
__declspec(naked) void read_peb(void) {
    __asm__ volatile(
        "movl %fs:0x30, %eax\n"
        "movb 2(%eax), %bl\n"
        ".byte 0x3e\n"
        "movl 0x10(%eax), %eax\n"
        "retl\n");
}

// mov al, sample_flag / ret
__declspec(naked) char read_flag(void) {
    __asm__ volatile(
        "movb _sample_flag, %al\n"
        "retl\n");
}

int Install(void) {
    HANDLE mutex = CreateMutexA(0, 0, "SampleMutex");
    if (read_flag()) {
        Sleep(1000);
    }
    CloseHandle(mutex);
    return 0;
}

int ServiceMain(void) {
    int s = socket(2, 1, 6);
    closesocket(s);
    return 0;
}

BOOL __stdcall DllMain(HANDLE module, DWORD reason, void *reserved) {
    (void)module;
    (void)reserved;
    if (reason == 1) {
        copy_byte();
        read_peb();
    }
    return 1;
}
