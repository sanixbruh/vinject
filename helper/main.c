#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/*
 * vinject-helper.exe
 * Runs inside the target Wine/Proton prefix.
 * Usage: vinject-helper.exe <pid|process_name.exe> <loadlib|manualmap> <dll_path>
 */

static void err(const char *msg) {
    DWORD e = GetLastError();
    fprintf(stderr, "ERROR: %s (GetLastError=%lu)\n", msg, (unsigned long)e);
    fflush(stderr);
}

static void info(const char *msg) {
    printf("[*] %s\n", msg);
    fflush(stdout);
}

static int ieq_w(const wchar_t *a, const wchar_t *b) {
    while (*a && *b) {
        wchar_t ca = *a++; wchar_t cb = *b++;
        if (ca >= L'A' && ca <= L'Z') ca += 32;
        if (cb >= L'A' && cb <= L'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return *a == *b;
}

static const wchar_t *basename_w(const wchar_t *p) {
    const wchar_t *s1 = wcsrchr(p, L'\\');
    const wchar_t *s2 = wcsrchr(p, L'/');
    const wchar_t *s = (s1 > s2) ? s1 : s2;
    return s ? s + 1 : p;
}

static void to_utf8(const wchar_t *w, char *out, size_t outsz) {
    if (!outsz) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)outsz - 1, NULL, NULL);
    if (n <= 0) { out[0] = '\0'; }
}

static void from_utf8(const char *a, wchar_t *out, size_t outcch) {
    if (!outcch) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, a, -1, out, (int)outcch);
    if (n <= 0) out[0] = L'\0';
}

static DWORD find_pid_by_name(const wchar_t *name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    DWORD found = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            const wchar_t *exe = basename_w(pe.szExeFile);
            if (ieq_w(exe, name)) {
                found = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static HANDLE open_target(DWORD pid, const wchar_t *name_hint) {
    DWORD access = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                   PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    HANDLE h = OpenProcess(access, FALSE, pid);
    if (h) return h;

    if (name_hint && name_hint[0]) {
        DWORD resolved = find_pid_by_name(name_hint);
        if (resolved && resolved != pid) {
            char name8[260]; char buf[320];
            to_utf8(name_hint, name8, sizeof(name8));
            snprintf(buf, sizeof(buf), "Direct OpenProcess(%lu) failed; resolved by name '%s' -> PID %lu",
                     (unsigned long)pid, name8, (unsigned long)resolved);
            info(buf);
            h = OpenProcess(access, FALSE, resolved);
            if (h) return h;
        } else if (resolved == 0) {
            char name8[260]; char buf[320];
            to_utf8(name_hint, name8, sizeof(name8));
            snprintf(buf, sizeof(buf), "Could not find process named '%s' via Toolhelp snapshot", name8);
            info(buf);
        }
    }

    h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    return h;
}

/* ---------- LoadLibraryW injection ---------- */

static int inject_loadlibrary(HANDLE hProc, const wchar_t *dllPathW) {
    size_t bytes = (wcslen(dllPathW) + 1) * sizeof(wchar_t);

    LPVOID remote = VirtualAllocEx(hProc, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) { err("VirtualAllocEx failed"); return 0; }

    if (!WriteProcessMemory(hProc, remote, dllPathW, bytes, NULL)) {
        err("WriteProcessMemory failed");
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        return 0;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) { err("GetModuleHandleW(kernel32) failed"); VirtualFreeEx(hProc, remote, 0, MEM_RELEASE); return 0; }

    FARPROC loader = GetProcAddress(k32, "LoadLibraryW");
    if (!loader) { err("GetProcAddress(LoadLibraryW) failed"); VirtualFreeEx(hProc, remote, 0, MEM_RELEASE); return 0; }

    char buf[256];
    snprintf(buf, sizeof(buf), "Remote buffer at %p, calling LoadLibraryW...", remote);
    info(buf);

    HANDLE thread = CreateRemoteThread(hProc, NULL, 0,
        (LPTHREAD_START_ROUTINE)loader, remote, 0, NULL);
    if (!thread) { err("CreateRemoteThread failed"); VirtualFreeEx(hProc, remote, 0, MEM_RELEASE); return 0; }

    WaitForSingleObject(thread, 10000);

    DWORD exitCode = 0;
    if (GetExitCodeThread(thread, &exitCode)) {
        snprintf(buf, sizeof(buf), "Remote thread exit code (HMODULE low32): 0x%08lX", (unsigned long)exitCode);
        info(buf);
        if (exitCode == 0) {
            info("Warning: LoadLibraryW returned NULL. DLL may have failed to load (missing deps, wrong arch, bad path, or DllMain returned FALSE).");
            CloseHandle(thread);
            return 0;
        }
    } else {
        info("Could not get remote thread exit code (thread was created).");
    }

    CloseHandle(thread);
    return 1;
}

/* ---------- LdrLoadDll injection ---------- */

typedef LONG (NTAPI *pLdrLoadDll)(PWSTR, PULONG, PVOID, PVOID);

typedef struct {
    pLdrLoadDll fnLdrLoadDll;
    WCHAR path[520];
    ULONG flags;
} LDR_PAYLOAD;

static DWORD WINAPI remote_ldr_stub(LDR_PAYLOAD *p) {
    /* UNICODE_STRING: Length, MaximumLength, Buffer (with padding on x64) */
    struct {
        USHORT Length;
        USHORT MaximumLength;
        ULONG  Pad;
        PWSTR  Buffer;
    } us;
    USHORT len = 0;
    while (p->path[len]) len++;
    us.Length = (USHORT)(len * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Pad = 0;
    us.Buffer = p->path;

    HANDLE mod = NULL;
    LONG st = p->fnLdrLoadDll(NULL, &p->flags, (PVOID)&us, (PVOID)&mod);
    return (DWORD)st;
}
static void remote_ldr_stub_end(void) { (void)remote_ldr_stub; }

static int inject_ldrloaddll(HANDLE hProc, const wchar_t *dllPathW) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) { err("GetModuleHandleW(ntdll) failed"); return 0; }

    pLdrLoadDll fnLoad = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    if (!fnLoad) { err("GetProcAddress(LdrLoadDll) failed"); return 0; }

    LDR_PAYLOAD payload;
    memset(&payload, 0, sizeof(payload));
    payload.fnLdrLoadDll = fnLoad;
    payload.flags = 0;
    wcsncpy(payload.path, dllPathW, 519);
    payload.path[519] = L'\0';

    SIZE_T payloadSize = sizeof(payload);
    SIZE_T stubSize = (SIZE_T)((uintptr_t)remote_ldr_stub_end - (uintptr_t)remote_ldr_stub);
    if (stubSize == 0 || stubSize > 4096) stubSize = 640;

    LPVOID remotePayload = VirtualAllocEx(hProc, NULL, payloadSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remotePayload) { err("VirtualAllocEx(payload) failed"); return 0; }
    if (!WriteProcessMemory(hProc, remotePayload, &payload, payloadSize, NULL)) {
        err("WriteProcessMemory(payload) failed");
        VirtualFreeEx(hProc, remotePayload, 0, MEM_RELEASE);
        return 0;
    }

    LPVOID remoteStub = VirtualAllocEx(hProc, NULL, stubSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remoteStub) { err("VirtualAllocEx(stub) failed"); VirtualFreeEx(hProc, remotePayload, 0, MEM_RELEASE); return 0; }
    if (!WriteProcessMemory(hProc, remoteStub, (LPCVOID)(uintptr_t)remote_ldr_stub, stubSize, NULL)) {
        err("WriteProcessMemory(stub) failed");
        VirtualFreeEx(hProc, remotePayload, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, remoteStub, 0, MEM_RELEASE);
        return 0;
    }

    info("Calling LdrLoadDll via remote thread...");

    HANDLE thread = CreateRemoteThread(hProc, NULL, 0,
        (LPTHREAD_START_ROUTINE)remoteStub, remotePayload, 0, NULL);
    if (!thread) { err("CreateRemoteThread(LdrLoadDll) failed"); return 0; }

    WaitForSingleObject(thread, 10000);
    DWORD exitCode = 0xFFFFFFFF;
    GetExitCodeThread(thread, &exitCode);
    CloseHandle(thread);

    char buf[256];
    snprintf(buf, sizeof(buf), "LdrLoadDll NTSTATUS: 0x%08lX", (unsigned long)exitCode);
    info(buf);

    if (exitCode == 0) {
        info("LdrLoadDll reported STATUS_SUCCESS.");
        return 1;
    }
    info("LdrLoadDll returned non-zero NTSTATUS.");
    return 0;
}

static void usage(void) {
    printf("vinject-helper (Windows-side injector for Wine/Proton)\n");
    printf("Usage:\n");
    printf("  vinject-helper.exe <pid|process_name.exe> <loadlib|manualmap> <dll_path>\n");
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 4) {
        usage();
        return 2;
    }

    const wchar_t *target = argv[1];
    const wchar_t *method = argv[2];
    const wchar_t *dllPath = argv[3];

    DWORD pid = 0;
    wchar_t *end = NULL;
    unsigned long v = wcstoul(target, &end, 10);
    if (end && *end == L'\0' && v > 0 && v < 0xFFFFFFFFul) {
        pid = (DWORD)v;
    }

    wchar_t name_hint[260] = {0};
    if (pid == 0) {
        wcsncpy(name_hint, target, 259);
        name_hint[259] = L'\0';
        pid = find_pid_by_name(name_hint);
        if (pid == 0) {
            char name8[260]; to_utf8(name_hint, name8, sizeof(name8));
            fprintf(stderr, "ERROR: Could not find process by name: %s\n", name8);
            return 3;
        }
        char name8[260]; char buf[320];
        to_utf8(name_hint, name8, sizeof(name8));
        snprintf(buf, sizeof(buf), "Resolved '%s' to PID %lu", name8, (unsigned long)pid);
        info(buf);
    }

    DWORD attr = GetFileAttributesW(dllPath);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        char path8[1024]; to_utf8(dllPath, path8, sizeof(path8));
        fprintf(stderr, "ERROR: DLL not found (from Windows side): %s\n", path8);
        fprintf(stderr, "Hint: make sure the path is accessible under Wine (Z:\\ mapping) and the file exists.\n");
        return 4;
    }

    {
        char buf[700];
        char path8[600]; to_utf8(dllPath, path8, sizeof(path8));
        char method8[64]; to_utf8(method, method8, sizeof(method8));
        snprintf(buf, sizeof(buf), "Target PID: %lu", (unsigned long)pid); info(buf);
        snprintf(buf, sizeof(buf), "Method: %s", method8); info(buf);
        snprintf(buf, sizeof(buf), "DLL: %s", path8); info(buf);
    }

    const wchar_t *hint = name_hint[0] ? name_hint : NULL;
    HANDLE hProc = open_target(pid, hint);
    if (!hProc) {
        err("OpenProcess failed. The target may be protected, 32/64-bit mismatch, or the PID is not valid in this Wine prefix.");
        return 5;
    }

    info("Process handle opened.");

    int ok = 0;
    if (ieq_w(method, L"standard") || ieq_w(method, L"std")) {
        info("Standard inject: trying LdrLoadDll first...");
        ok = inject_ldrloaddll(hProc, dllPath);
        if (!ok) {
            info("LdrLoadDll path failed, falling back to LoadLibraryW...");
            ok = inject_loadlibrary(hProc, dllPath);
        }
        if (!ok) {
            info("Standard inject failed on both LdrLoadDll and LoadLibraryW.");
        }
    } else if (ieq_w(method, L"loadlib") || ieq_w(method, L"loadlibrary")) {
        ok = inject_loadlibrary(hProc, dllPath);
    } else if (ieq_w(method, L"manualmap") || ieq_w(method, L"ldr") || ieq_w(method, L"ldrloaddll")) {
        info("Using LdrLoadDll injection path (native NT loader).");
        ok = inject_ldrloaddll(hProc, dllPath);
        if (!ok) {
            info("LdrLoadDll path failed, falling back to LoadLibraryW...");
            ok = inject_loadlibrary(hProc, dllPath);
        }
    } else {
        char method8[64]; to_utf8(method, method8, sizeof(method8));
        fprintf(stderr, "ERROR: Unknown method '%s'. Use standard, loadlib or manualmap.\n", method8);
        CloseHandle(hProc);
        return 6;
    }

    CloseHandle(hProc);

    if (ok) {
        printf("[+] Injection completed successfully.\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "ERROR: Injection failed.\n");
    return 1;
}
