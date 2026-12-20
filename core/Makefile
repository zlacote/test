# Freestanding build and invariant checks for Ayana core runtime objects.
# Enforces zero external symbols and bounded stack frames (execution-model 12a).

CC ?= gcc
NM ?= nm
PYTHON ?= python3
ARCH ?= aarch64
BUILD_DIR ?= ../build
GEN_DIR := $(BUILD_DIR)/gen
OBJ_DIR := $(BUILD_DIR)/obj

CFLAGS_FREESTANDING := -std=c11 -O2 -ffreestanding -fno-builtin -fno-stack-protector \
  -Wall -Wextra -Werror -Wframe-larger-than=512 \
  -Iinclude -I$(GEN_DIR)

EXTRA_CFLAGS ?=

GEN_HEADERS := $(GEN_DIR)/syscall_table_gen.h $(GEN_DIR)/bpf_filter_gen.h
CORE_MODS := filter dispatch util uaccess alloc stacks fd_policy brk elf_load prog_seccomp signals token shared_state keeper_ipc vfd mount ns_uts_time ns_user ns_pid engine_min
OBJS := $(addprefix $(OBJ_DIR)/,$(addsuffix .o,$(CORE_MODS)))

.PHONY: all generate check-invariants clean

all: generate $(OBJS) check-invariants

generate: $(GEN_HEADERS)

$(GEN_HEADERS): syscalls/$(ARCH).tbl ../tools/gen-syscalls.py
	$(PYTHON) ../tools/gen-syscalls.py --arch $(ARCH) --table syscalls/$(ARCH).tbl --out-dir $(GEN_DIR)

$(OBJ_DIR)/%.o: runtime/%.c $(GEN_HEADERS)
	@mkdir -p $(OBJ_DIR)
	$(CC) $(CFLAGS_FREESTANDING) $(EXTRA_CFLAGS) -c $< -o $@

check-invariants: $(OBJS)
	@for obj in $(OBJS); do \
	  undef=$$($(NM) -u "$$obj" | awk '$$2 !~ /^ayana_/'); \
	  if [ -n "$$undef" ]; then \
	    echo "ERROR: external symbols found in $$obj:"; \
	    echo "$$undef"; \
	    exit 1; \
	  fi; \
	done
	@echo "core invariants OK: 0 external symbols, stack frames <= 512 B."

clean:
	rm -rf $(BUILD_DIR)
