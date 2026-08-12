#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <assert.h>
#include <iostream>
#include <string.h>
#include <map>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <capstone/capstone.h>

using namespace std;

string program_name = "";
uint64_t start_address, end_address;
int text_section_size;

struct Breakpoint {
    int id;
    uint64_t code;
    uint8_t bytes[8];
    string mnemonic;
    string op_str;
    size_t size;
    bool if_print = false;
};

map<uint64_t, Breakpoint> breakpoints;
int max_breakpoint_id = 0;

void errquit(const char *msg) {
	perror(msg);
	exit(-1);
}

void get_text_section_size(const char *program_name) {
    FILE *fp;
    char command[100];
    sprintf(command, "size -A -d %s", program_name);
    fp = popen(command, "r");
    if (fp == NULL) errquit("popen");
    char buffer[100];
    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
        if (strstr(buffer, ".text") != NULL) {
            sscanf(buffer, "%*s %d", &text_section_size);
            break;
        }
    }
    pclose(fp);
}

int disassemble(csh handle, pid_t child_pid, int syscall_offset) {
    user_regs_struct regs;
    uint64_t address;
    ptrace(PTRACE_GETREGS, child_pid, 0, &regs);
    address = regs.rip + syscall_offset;

    size_t max_size = 80;
    uint64_t code[max_size / 8];
    for (size_t i = 0; i < max_size / 8; i++) {
        code[i] = ptrace(PTRACE_PEEKTEXT, child_pid, address + i * 8, 0);
    }

    cs_insn *insn;
    size_t count;
    uint8_t bytearray[max_size];
    for (size_t i = 0; i < max_size; i++) {
        bytearray[i] = ((unsigned char *) (&code[i / 8]))[i % 8];
    }
    count = cs_disasm(handle, bytearray, max_size, address, 0, &insn);
    if (count > 5)
        count = 5;

    for (auto it = breakpoints.begin(); it != breakpoints.end(); it++) {
        it->second.if_print = false;
    }

    if (count > 0) {
        for (size_t i = 0; i < count; i++) {
            if (insn[i].address >= end_address) {
                printf("** the address is out of the range of the text section.\n");
                break;
            }

            map<uint64_t, Breakpoint>::iterator it;
            for (it = breakpoints.begin(); it != breakpoints.end(); it++) {
                if (insn[i].address >= it->first && insn[i].address < it->first + it->second.size) {
                    break;
                }
            }

            if (it == breakpoints.end()) {
                printf("\t%lx: ", insn[i].address);
                for (size_t j = 0; j < insn[i].size; j++) {
                    printf("%02x ", insn[i].bytes[j]);
                }
                printf("%*s\t%s\t%s\n", (int)(24 - insn[i].size * 3), "", insn[i].mnemonic, insn[i].op_str);
            } else {
                if (!it->second.if_print) {
                    printf("\t%lx: ", it->first);
                    for (size_t j = 0; j < it->second.size; j++) {
                        printf("%02x ", it->second.bytes[j]);
                    }
                    printf("%*s\t%s\t%s\n", (int)(24 - it->second.size * 3), "", it->second.mnemonic.c_str(), it->second.op_str.c_str());
                    it->second.if_print = true;
                } else {
                    count++;
                }
            }
        }
        cs_free(insn, count);
    } else {
        printf("** the target program terminated.\n");
        return -1;
    }
    return 0;
}

void disassemble_breakpoint_instruction(csh handle, uint64_t address, Breakpoint &bp) {
    uint8_t bytearray[8];
    for (int i = 0; i < 8; i++) {
        bytearray[i] = (bp.code >> (i * 8)) & 0xFF;
    }
    cs_insn *insn;
    size_t count;
    count = cs_disasm(handle, bytearray, 8, address, 0, &insn);
    if (count > 0) {
        bp.mnemonic = insn[0].mnemonic;
        bp.op_str = insn[0].op_str;
        bp.size = insn[0].size;
        for (int i = 0; i < insn[0].size; i++) {
            bp.bytes[i] = insn[0].bytes[i];
        }
        cs_free(insn, count);
    }
}

void print_regs(user_regs_struct regs) {
    printf("$rax 0x%016llx    $rbx 0x%016llx    $rcx 0x%016llx\n", regs.rax, regs.rbx, regs.rcx);
    printf("$rdx 0x%016llx    $rsi 0x%016llx    $rdi 0x%016llx\n", regs.rdx, regs.rsi, regs.rdi);
    printf("$rbp 0x%016llx    $rsp 0x%016llx    $r8  0x%016llx\n", regs.rbp, regs.rsp, regs.r8);
    printf("$r9  0x%016llx    $r10 0x%016llx    $r11 0x%016llx\n", regs.r9, regs.r10, regs.r11);
    printf("$r12 0x%016llx    $r13 0x%016llx    $r14 0x%016llx\n", regs.r12, regs.r13, regs.r14);
    printf("$r15 0x%016llx    $rip 0x%016llx    $eflags 0x%016llx\n", regs.r15, regs.rip, regs.eflags);
}

int main(int argc, char *argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    string input;

    if (argc == 2) {
        program_name = argv[1];
    } else {
        while (1) {
            printf("(sdb) ");
            getline(cin, input);
            if (input.find("load ") == 0) {
                program_name = input.substr(5);
                break;
            } else {
                printf("** please load a program first.\n");
            }
        }
    }

    pid_t child_pid = fork();
    if (child_pid == -1) {
        errquit("fork");
    } else if (child_pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) errquit("ptrace_traceme");
        execlp(program_name.c_str(), program_name.c_str(), NULL);
    } else {
        int status;
        if (waitpid(child_pid, &status, 0) == -1) errquit("waitpid");
        ptrace(PTRACE_SETOPTIONS, child_pid, 0, PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD);

        user_regs_struct regs;
        ptrace(PTRACE_GETREGS, child_pid, 0, &regs);
        start_address = regs.rip;

        printf("** program '%s' loaded. entry point 0x%lx.\n", program_name.c_str(), start_address);

        get_text_section_size(program_name.c_str());
        end_address = start_address + text_section_size;

        csh handle;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) errquit("cs_open");

        if (disassemble(handle, child_pid, 0) < 0) {
            cs_close(&handle);
            exit(-1);
        }

        int syscall_enter = 0x01;
        while (WIFSTOPPED(status)) {
            printf("(sdb) ");
            getline(cin, input);
            
            if (input == "q") {
                break;
            } else if (input == "si") {
                user_regs_struct regs;
                ptrace(PTRACE_GETREGS, child_pid, 0, &regs);

                if(ptrace(PTRACE_SINGLESTEP, child_pid, 0, 0) < 0) {
                    cs_close(&handle);
                    errquit("ptrace_singlestep");
                }
                if(waitpid(child_pid, &status, 0) < 0) {
                    cs_close(&handle);
                    errquit("si waitpid");
                }

                // re-set a breakpoint if the previous instruction is a breakpoint
                if (breakpoints.find(regs.rip) != breakpoints.end()) {
                    // printf("si regs.rip: %llx\n", regs.rip);
                    if (ptrace(PTRACE_POKETEXT, child_pid, regs.rip, (breakpoints[regs.rip].code & 0xFFFFFFFFFFFFFF00) | 0xCC) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_poketext");
                    }
                }

                user_regs_struct regs_finish;
                ptrace(PTRACE_GETREGS, child_pid, 0, &regs_finish);
                uint64_t code = ptrace(PTRACE_PEEKTEXT, child_pid, regs_finish.rip, 0);
                // if the next instruction is a breakpoint, consider it as executed
                if (breakpoints.find(regs_finish.rip) != breakpoints.end() && (code & 0xFF) == 0xCC) {
                    printf("** hit a breakpoint at 0x%llx.\n", regs_finish.rip);
                    if (ptrace(PTRACE_POKETEXT, child_pid, regs_finish.rip, breakpoints[regs_finish.rip].code) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_poketext");
                    }
                    // regs_finish.rip++;
                }
            } else if (input == "cont") {
                user_regs_struct regs;
                ptrace(PTRACE_GETREGS, child_pid, 0, &regs);

                if (breakpoints.find(regs.rip) != breakpoints.end()) {
                    if (ptrace(PTRACE_SINGLESTEP, child_pid, 0, 0) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_singlestep");
                    }
                    if (waitpid(child_pid, &status, 0) < 0) {
                        cs_close(&handle);
                        errquit("cont waitpid");
                    }

                    if (ptrace(PTRACE_POKETEXT, child_pid, regs.rip, (breakpoints[regs.rip].code & 0xFFFFFFFFFFFFFF00) | 0xCC) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_poketext");
                    }
                }

                if(ptrace(PTRACE_CONT, child_pid, 0, 0) < 0) {
                    cs_close(&handle);
                    errquit("ptrace_cont");
                }
                if(waitpid(child_pid, &status, 0) < 0) {
                    cs_close(&handle);
                    errquit("cont waitpid");
                }
            } else if (input == "syscall") {
                user_regs_struct regs;
                ptrace(PTRACE_GETREGS, child_pid, 0, &regs);
                uint64_t code = ptrace(PTRACE_PEEKTEXT, child_pid, regs.rip, 0);

                if (breakpoints.find(regs.rip) != breakpoints.end()) {
                    if (ptrace(PTRACE_SINGLESTEP, child_pid, 0, 0) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_singlestep");
                    }
                    if (waitpid(child_pid, &status, 0) < 0) {
                        cs_close(&handle);
                        errquit("cont waitpid");
                    }

                    if (ptrace(PTRACE_POKETEXT, child_pid, regs.rip, (breakpoints[regs.rip].code & 0xFFFFFFFFFFFFFF00) | 0xCC) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_poketext");
                    }
                }

                if (ptrace(PTRACE_SYSCALL, child_pid, 0, 0) < 0) {
                    cs_close(&handle);
                    errquit("ptrace_syscall");
                }
                if (waitpid(child_pid, &status, 0) < 0) {
                    cs_close(&handle);
                    errquit("syscall waitpid");
                }
            } else if (input.find("break ") == 0) {
                uint64_t address;
                sscanf(input.substr(6).c_str(), "%lx", &address);

                Breakpoint bp;
                bp.id = max_breakpoint_id++;
                bp.code = ptrace(PTRACE_PEEKTEXT, child_pid, address, 0);
                disassemble_breakpoint_instruction(handle, address, bp);
                breakpoints[address] = bp;

                if (ptrace(PTRACE_POKETEXT, child_pid, address, (bp.code & 0xFFFFFFFFFFFFFF00) | 0xCC) < 0) {
                    cs_close(&handle);
                    errquit("ptrace_poketext");
                }

                printf("** set a breakpoint at 0x%lx.\n", address);
            } else if (input.find("delete ") == 0) {
                int id;
                sscanf(input.substr(7).c_str(), "%d", &id);
                map<uint64_t, Breakpoint>::iterator it;
                for (it = breakpoints.begin(); it != breakpoints.end(); it++) {
                    if (it->second.id == id) {
                        break;
                    }
                }
                if (it == breakpoints.end()) {
                    printf("** breakpoint %d does not exist.\n", id);
                } else {
                    if (ptrace(PTRACE_POKETEXT, child_pid, it->first, it->second.code) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_poketext");
                    }
                    breakpoints.erase(it);
                    printf("** delete breakpoint %d.\n", id);
                }
            } else if (input.find("patch ") == 0) {
                uint64_t patch_address;
                uint64_t patch_value;
                int len;
                sscanf(input.substr(6).c_str(), "%lx %lx %d", &patch_address, &patch_value, &len);
                if (len != 1 && len != 2 && len != 4 && len != 8) {
                    printf("** the length should be either 1, 2, 4, or 8.\n");
                    continue;
                }

                map<uint64_t, Breakpoint>::iterator it;
                for (it = breakpoints.begin(); it != breakpoints.end(); it++) {
                    // if the patched area overlaps with a breakpoint area
                    if (patch_address + len > it->first && patch_address < it->first + it->second.size) {
                        // recover the breakpoint
                        if (ptrace(PTRACE_POKETEXT, child_pid, it->first, it->second.code) < 0) {
                            cs_close(&handle);
                            errquit("ptrace_poketext");
                        }
                        break;
                    }
                }

                uint64_t code = ptrace(PTRACE_PEEKTEXT, child_pid, patch_address, 0);
                uint64_t mask = 0xFFFFFFFFFFFFFFFF >> (8 - len) * 8;
                code = (code & ~mask) | (patch_value & mask);

                if (ptrace(PTRACE_POKETEXT, child_pid, patch_address, code) < 0) {
                    cs_close(&handle);
                    errquit("ptrace_poketext");
                }

                if (it != breakpoints.end()) {
                    it->second.code = ptrace(PTRACE_PEEKTEXT, child_pid, it->first, 0);
                    disassemble_breakpoint_instruction(handle, it->first, it->second);

                    if (ptrace(PTRACE_POKETEXT, child_pid, it->first, (it->second.code & 0xFFFFFFFFFFFFFF00) | 0xCC) < 0) {
                        cs_close(&handle);
                        errquit("ptrace_poketext");
                    }
                }

                printf("** patch memory at address 0x%lx.\n", patch_address);
            } else if (input == "info break") {
                if (breakpoints.empty()) {
                    printf("** no breakpoints.\n");
                } else {
                    printf("Num\tAddress\n");
                    // for (auto it = breakpoints.begin(); it != breakpoints.end(); it++) {
                    //     printf("%d\t0x%lx\n", it->second.id, it->first);
                    // }

                    // sort with breakpoint id
                    map<int, uint64_t> sorted_breakpoints;
                    for (auto it = breakpoints.begin(); it != breakpoints.end(); it++) {
                        sorted_breakpoints[it->second.id] = it->first;
                    }
                    for (auto it = sorted_breakpoints.begin(); it != sorted_breakpoints.end(); it++) {
                        printf("%d\t0x%lx\n", it->first, it->second);
                    }
                }
            } else if (input == "info reg") {
                ptrace(PTRACE_GETREGS, child_pid, 0, &regs);
                print_regs(regs);
            } else {
                printf("** unknown command.\n");
                continue;
            }

            if (WSTOPSIG(status) & 0x80) {
                ptrace(PTRACE_GETREGS, child_pid, 0, &regs);
                if (syscall_enter)
                    printf("** enter a syscall(%lld) at 0x%llx.\n", regs.orig_rax, regs.rip-2);
                else
                    printf("** leave a syscall(%lld) = %lld at 0x%llx.\n", regs.orig_rax, regs.rax, regs.rip-2);
                syscall_enter ^= 0x01;
            } else if (WSTOPSIG(status) == SIGTRAP) {
                siginfo_t si;
                if (ptrace(PTRACE_GETSIGINFO, child_pid, 0, &si) < 0) {
                    cs_close(&handle);
                    errquit("ptrace_getsiginfo");
                }
                if (si.si_code == SI_KERNEL || si.si_code == TRAP_BRKPT) {
                    uint64_t address;
                    ptrace(PTRACE_GETREGS, child_pid, 0, &regs);
                    address = regs.rip - 1;
                    if (breakpoints.find(address) != breakpoints.end()) {
                        printf("** hit a breakpoint at 0x%lx.\n", address);
                        uint64_t code = ptrace(PTRACE_PEEKTEXT, child_pid, address, 0);

                        if (ptrace(PTRACE_POKETEXT, child_pid, address, breakpoints[address].code) < 0) {
                            cs_close(&handle);
                            errquit("ptrace_poketext");
                        }
                        regs.rip = address;
                        if (ptrace(PTRACE_SETREGS, child_pid, 0, &regs) < 0) {
                            cs_close(&handle);
                            errquit("ptrace_setregs");
                        }
                    }
                }
            }

            if (input == "si" || input == "cont" || (input == "syscall" && !(WSTOPSIG(status) & 0x80))) {
                if (disassemble(handle, child_pid, 0) < 0)
                    break;
            } else if (input == "syscall" && (WSTOPSIG(status) & 0x80)) {
                if (disassemble(handle, child_pid, -2) < 0)
                    break;
            }
        }

        cs_close(&handle);

    }

    return 0;
}