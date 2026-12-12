// SPDX-License-Identifier: GPL-2.0
/* abi_probe.c - print abi_check.c's layout pins. Not built by default: cc -Iinclude. */
#include <stdio.h>
#include <stddef.h>

#include "bfd_shared.h"
#include "bfd_abi.h"

#define S(t)                                                                                      \
	printf("_Static_assert(sizeof(struct %s) == %zu, \"sizeof(struct %s)\");\n", #t,          \
	       sizeof(struct t), #t)

static const struct {
	const char *type;
	const char *name;
	size_t off;
} members[] = {
#define M(t, f) { #t, #f, offsetof(struct t, f) },
	BFD_ABI_MEMBERS(M)
#undef M
};

int main(void)
{
	S(bfd_ctrl_pkt);
	S(bfd_addr);
	S(session_key);
	S(session_state);
	S(bfd_event);
	S(xdp_auth_key);
	S(tx_cfg);
	for (unsigned int i = 0; i < sizeof(members) / sizeof(members[0]); i++)
		printf("_Static_assert(offsetof(struct %s, %s) == %zu, \"offsetof(struct %s, %s)\");\n",
		       members[i].type, members[i].name, members[i].off, members[i].type,
		       members[i].name);
	return 0;
}
