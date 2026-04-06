#define _CRT_SECURE_NO_WARNINGS
#include <Windows.h>
#include <TlHelp32.h>
#include <winternl.h>
#include <stdio.h>

#pragma comment(lib, "ntdll.lib")

typedef NTSTATUS(NTAPI* pNtAllocateVirtualMemory)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS(NTAPI* pNtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI* pNtProtectVirtualMemory)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS(NTAPI* pNtCreateThreadEx)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

pNtAllocateVirtualMemory NtAllocateVirtualMemory = 0;
pNtWriteVirtualMemory NtWriteVirtualMemory = 0;
pNtProtectVirtualMemory NtProtectVirtualMemory = 0;
pNtCreateThreadEx NtCreateThreadEx = 0;
pNtQueryInformationProcess NtQueryInformationProcess11 = 0;

void ResolveNtFunctions() {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtAllocateVirtualMemory = (pNtAllocateVirtualMemory)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    NtWriteVirtualMemory = (pNtWriteVirtualMemory)GetProcAddress(ntdll, "NtWriteVirtualMemory");
    NtProtectVirtualMemory = (pNtProtectVirtualMemory)GetProcAddress(ntdll, "NtProtectVirtualMemory");
    NtCreateThreadEx = (pNtCreateThreadEx)GetProcAddress(ntdll, "NtCreateThreadEx");
    NtQueryInformationProcess11 = (pNtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
}

DWORD GetProcessIdByName(const wchar_t* name) {
    PROCESSENTRY32W pe = { sizeof(pe) };
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

void CleanPEB(HANDLE hProcess, void* dllBase) {
    PROCESS_BASIC_INFORMATION pbi;
    ULONG retLen;
    NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
    if (!pbi.PebBaseAddress) return;
    PPEB_LDR_DATA ldr;
    ReadProcessMemory(hProcess, (BYTE*)pbi.PebBaseAddress + 0x18, &ldr, sizeof(ldr), 0);
    if (!ldr) return;
    LIST_ENTRY head, entry;
    ReadProcessMemory(hProcess, &ldr->InMemoryOrderModuleList, &head, sizeof(head), 0);
    LIST_ENTRY* next = head.Flink;
    while (next != &head) {
        LDR_DATA_TABLE_ENTRY lte;
        ReadProcessMemory(hProcess, CONTAINING_RECORD(next, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks), &lte, sizeof(lte), 0);
        if ((uintptr_t)lte.DllBase == (uintptr_t)dllBase) {
            LIST_ENTRY* prev = lte.InMemoryOrderLinks.Blink;
            LIST_ENTRY* cur = &lte.InMemoryOrderLinks;
            LIST_ENTRY* flink = lte.InMemoryOrderLinks.Flink;
            WriteProcessMemory(hProcess, prev, &flink, sizeof(prev), 0);
            WriteProcessMemory(hProcess, (BYTE*)flink + 8, &prev, sizeof(prev), 0);
            break;
        }
        next = lte.InMemoryOrderLinks.Flink;
    }
}

void* ManualMapDll(const char* dllData, size_t dllSize) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)dllData;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(dllData + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    void* imageBase = VirtualAlloc((void*)nt->OptionalHeader.ImageBase, nt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!imageBase) {
        imageBase = VirtualAlloc(0, nt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    }
    if (!imageBase) return 0;
    memcpy(imageBase, dllData, nt->OptionalHeader.SizeOfHeaders);
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (section->SizeOfRawData) {
            memcpy((BYTE*)imageBase + section->VirtualAddress, dllData + section->PointerToRawData, section->SizeOfRawData);
        }
        section++;
    }
    uintptr_t delta = (uintptr_t)imageBase - nt->OptionalHeader.ImageBase;
    if (delta) {
        PIMAGE_DATA_DIRECTORY relocDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (relocDir->Size) {
            uintptr_t relocAddr = (uintptr_t)imageBase + relocDir->VirtualAddress;
            PIMAGE_BASE_RELOCATION reloc = (PIMAGE_BASE_RELOCATION)relocAddr;
            while (reloc->VirtualAddress) {
                DWORD count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
                WORD* list = (WORD*)(reloc + 1);
                for (DWORD i = 0; i < count; i++) {
                    if (list[i] >> 12) {
                        uintptr_t* patch = (uintptr_t*)((BYTE*)imageBase + reloc->VirtualAddress + (list[i] & 0xFFF));
                        *patch += delta;
                    }
                }
                reloc = (PIMAGE_BASE_RELOCATION)((BYTE*)reloc + reloc->SizeOfBlock);
            }
        }
    }
    PIMAGE_IMPORT_DESCRIPTOR import = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)imageBase + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    while (import->Name) {
        const char* modName = (const char*)((BYTE*)imageBase + import->Name);
        HMODULE hMod = GetModuleHandleA(modName);
        if (!hMod) hMod = LoadLibraryA(modName);
        PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)imageBase + import->FirstThunk);
        PIMAGE_THUNK_DATA origThunk = (PIMAGE_THUNK_DATA)((BYTE*)imageBase + import->OriginalFirstThunk);
        while (thunk->u1.AddressOfData) {
            FARPROC func = 0;
            if (origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG) {
                func = GetProcAddress(hMod, (LPCSTR)(origThunk->u1.Ordinal & 0xFFFF));
            }
            else {
                PIMAGE_IMPORT_BY_NAME name = (PIMAGE_IMPORT_BY_NAME)((BYTE*)imageBase + thunk->u1.AddressOfData);
                func = GetProcAddress(hMod, name->Name);
            }
            if (func) thunk->u1.Function = (ULONGLONG)func;
            thunk++;
            origThunk++;
        }
import++;
    }
    if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress) {
        PIMAGE_TLS_DIRECTORY tls = (PIMAGE_TLS_DIRECTORY)((BYTE*)imageBase + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        if (tls->AddressOfCallBacks) {
            PIMAGE_TLS_CALLBACK* callback = (PIMAGE_TLS_CALLBACK*)tls->AddressOfCallBacks;
            while (*callback) {
                (*callback)(imageBase, DLL_PROCESS_ATTACH, 0);
                callback++;
            }
        }
    }
    DWORD old;
    VirtualProtect(imageBase, nt->OptionalHeader.SizeOfImage, PAGE_EXECUTE_READWRITE, &old);
    return imageBase;
}

bool InjectLoadLibrary(HANDLE hProcess, const char* dllPath) {
    size_t pathLen = strlen(dllPath) + 1;
    void* remotePath = 0;
    SIZE_T size = pathLen;
    NTSTATUS status = NtAllocateVirtualMemory(hProcess, &remotePath, 0, &size, MEM_COMMIT, PAGE_READWRITE);
    if (!NT_SUCCESS(status)) {
        printf("NtAllocateVirtualMemory failed: 0x%X\n", status);
        return false;
    }
    status = NtWriteVirtualMemory(hProcess, remotePath, (void*)dllPath, pathLen, 0);
    if (!NT_SUCCESS(status)) {
        printf("NtWriteVirtualMemory failed: 0x%X\n", status);
        NtAllocateVirtualMemory(hProcess, &remotePath, 0, &size, MEM_RELEASE, PAGE_NOACCESS);
        return false;
    }
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    void* loadLib = GetProcAddress(kernel32, "LoadLibraryA");
    HANDLE hThread = 0;
    status = NtCreateThreadEx(&hThread, THREAD_ALL_ACCESS, 0, hProcess, loadLib, remotePath, 0, 0, 0, 0, 0);
    if (!NT_SUCCESS(status)) {
        printf("NtCreateThreadEx failed: 0x%X\n", status);
        NtAllocateVirtualMemory(hProcess, &remotePath, 0, &size, MEM_RELEASE, PAGE_NOACCESS);
        return false;
    }
    WaitForSingleObject(hThread, 5000);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);
    NtAllocateVirtualMemory(hProcess, &remotePath, 0, &size, MEM_RELEASE, PAGE_NOACCESS);
    if (exitCode == 0) {
        printf("LoadLibrary returned 0 – DLL failed to load. Check dependencies or architecture.\n");
        return false;
    }
    printf("LoadLibrary succeeded, module base: 0x%p\n", (void*)exitCode);
    return true;
}

bool InjectManualMap(HANDLE hProcess, const char* dllPath) {
    FILE* f = fopen(dllPath, "rb");
    if (!f) {
        printf("Cannot open DLL file: %s\n", dllPath);
        return false;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    char* buffer = new char[size];
    fread(buffer, 1, size, f);
    fclose(f);
    void* localBase = ManualMapDll(buffer, size);
    delete[] buffer;
    if (!localBase) {
        printf("ManualMapDll failed on local copy\n");
        return false;
    }
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)localBase;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)localBase + dos->e_lfanew);
    SIZE_T imageSize = nt->OptionalHeader.SizeOfImage;
    void* remoteBase = 0;
    SIZE_T remoteSize = imageSize;
    NTSTATUS status = NtAllocateVirtualMemory(hProcess, &remoteBase, 0, &remoteSize, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!NT_SUCCESS(status)) {
        printf("NtAllocateVirtualMemory for manual map failed: 0x%X\n", status);
        VirtualFree(localBase, 0, MEM_RELEASE);
        return false;
    }
    char* encrypted = new char[imageSize];
    memcpy(encrypted, localBase, imageSize);
    for (SIZE_T i = 0; i < imageSize; i++) encrypted[i] ^= 0xAA;
    status = NtWriteVirtualMemory(hProcess, remoteBase, encrypted, imageSize, 0);
    delete[] encrypted;
    VirtualFree(localBase, 0, MEM_RELEASE);
    if (!NT_SUCCESS(status)) {
        printf("NtWriteVirtualMemory for manual map failed: 0x%X\n", status);
        NtAllocateVirtualMemory(hProcess, &remoteBase, 0, &remoteSize, MEM_RELEASE, PAGE_NOACCESS);
        return false;
    }
    DWORD old;
    SIZE_T protectSize = imageSize;
    status = NtProtectVirtualMemory(hProcess, &remoteBase, &protectSize, PAGE_EXECUTE_READWRITE, &old);
    if (!NT_SUCCESS(status)) {
        printf("NtProtectVirtualMemory failed: 0x%X\n", status);
    }
    void* entryPoint = (void*)((BYTE*)remoteBase + nt->OptionalHeader.AddressOfEntryPoint);
    HANDLE hThread = 0;
    status = NtCreateThreadEx(&hThread, THREAD_ALL_ACCESS, 0, hProcess, entryPoint, 0, 0, 0, 0, 0, 0);
    if (!NT_SUCCESS(status)) {
        printf("NtCreateThreadEx for manual map failed: 0x%X\n", status);
        return false;
    }
    WaitForSingleObject(hThread, 5000);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);
    if (exitCode != 0) {
        printf("Manual map thread returned %d (non-zero may be error)\n", exitCode);
    }
    CleanPEB(hProcess, remoteBase);
    printf("Manual map injection done, module at 0x%p\n", remoteBase);
    return true;
}

int main() {
    ResolveNtFunctions();
    const wchar_t* targetProcess = L"HD-Player.exe";
    const char* dllPath = "C:\\0360\\opnegl\\Universal-OpenGL-2-Kiero-Hook-master\\x64\\Release\\dll.dll";
    printf("Waiting for process: %ls\n", targetProcess);
    DWORD pid = 0;
    for (int i = 0; i < 30; i++) {
        pid = GetProcessIdByName(targetProcess);
        if (pid) break;
        Sleep(1000);
    }
    if (!pid) {
        printf("Process %ls not found after 30 seconds.\n", targetProcess);
        return 1;
    }
    printf("Found %ls with PID: %d\n", targetProcess, pid);
    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProcess) {
        printf("OpenProcess failed. Run as admin.\n");
        return 1;
    }
    printf("Try LoadLibrary injection...\n");
    if (InjectLoadLibrary(hProcess, dllPath)) {
        printf("LoadLibrary injection succeeded.\n");
    }
    else {
        printf("LoadLibrary failed, trying manual map...\n");
        if (InjectManualMap(hProcess, dllPath)) {
            printf("Manual map injection succeeded.\n");
        }
        else {
            printf("Both injection methods failed.\n");
        }
    }
    CloseHandle(hProcess);
    system("pause");
    return 0;
}