/*
 * Frame mutation hooks for fuzzing hostapd's transmit paths
 * Copyright (c) 2025, Noam Rathaus <rathaus@gmail.com>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#ifndef FUZZ_H
#define FUZZ_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Which header the frame starts with, so the mutation can be kept out of the
 * fields that would get it discarded before anything parses it. */
enum fuzz_frame_type {
	FUZZ_TYPE_IEEE80211_MGMT = 1,
	FUZZ_TYPE_IEEE802_1X_HDR = 2,
	/* An 802.11 frame body with no header in front of it: what a
	 * station hands the driver to wrap, mutated from offset 0. */
	FUZZ_TYPE_FRAME_BODY = 3,
};

#ifdef CONFIG_FUZZ

/* False when FUZZ_DISABLE=1, so a fuzzing build can still be run as a normal
 * AP without rebuilding. Always false when built without CONFIG_FUZZ. */
int fuzz_enabled(void);

/*
 * Mutate one byte of 'buf' and log both the mutation and the resulting frame.
 * Called through the apply_mutation() macro below, which also declares the
 * target; call it directly only where the target name is not a literal, and
 * declare each name that can reach it with FUZZ_TARGET() at its origin.
 */
void fuzz_apply_mutation(const char *target, enum fuzz_frame_type type,
			 uint8_t *buf, size_t len);

/*
 * Same as apply_mutation(), but the frame hexdump is not emitted yet: the
 * caller must follow up with fuzz_log_sent_frame() once the frame is final.
 * Use this where the frame is integrity-protected after the mutation point
 * (EAPOL-Key MIC), so that the log shows the bytes actually transmitted.
 */
void fuzz_apply_mutation_defer_log(const char *target,
				   enum fuzz_frame_type type,
				   uint8_t *buf, size_t len);

/* Emit the frame hexdump held back by apply_mutation_defer_log(). Safe to call
 * when no mutation is pending; it is then a no-op. */
void fuzz_log_sent_frame(const uint8_t *buf, size_t len);

/* Read an integer tunable from the environment, or 'fallback' if unset. */
int fuzz_env_int(const char *name, int fallback);

/*
 * Declare a target name and evaluate to it. 'name' must be a string literal
 * (anything else fails to compile, which is the point): a pointer to it is
 * placed in the fuzz_targets section, so the set of names a binary declares
 * is exactly the set of call sites linked into it. No list is kept by hand,
 * and a hook that is removed, #ifdef'd out or not linked into a program
 * disappears from that program's declaration with it.
 */
#define FUZZ_TARGET(name) (__extension__ ({				\
	static const char *const fuzz_target_entry_			\
		__attribute__((section("fuzz_targets"), used)) = name;	\
	fuzz_target_entry_;						\
}))

/* Print "fuzz targets: <name> ..." and a newline: every target declared in
 * this binary, each once, in link order. */
void fuzz_print_targets(FILE *out);

#else /* CONFIG_FUZZ */

/*
 * Not a fuzzing build. Every hook compiles away to nothing, so most call sites
 * need no #ifdef of their own and an ordinary build transmits unmodified
 * frames. fuzz_enabled() folding to a constant 0 is what lets a caller's
 * surrounding logic drop out as dead code.
 */

static inline int fuzz_enabled(void)
{
	return 0;
}

static inline void fuzz_apply_mutation(const char *target,
				       enum fuzz_frame_type type, uint8_t *buf,
				       size_t len)
{
}

static inline void fuzz_apply_mutation_defer_log(const char *target,
						 enum fuzz_frame_type type,
						 uint8_t *buf, size_t len)
{
}

#define FUZZ_TARGET(name) (name)

static inline void fuzz_log_sent_frame(const uint8_t *buf, size_t len)
{
}

static inline int fuzz_env_int(const char *name, int fallback)
{
	return fallback;
}

#endif /* CONFIG_FUZZ */

/* The hooks. The target must be a string literal; see FUZZ_TARGET(). */
#define apply_mutation(target, type, buf, len) \
	fuzz_apply_mutation(FUZZ_TARGET(target), (type), (buf), (len))
#define apply_mutation_defer_log(target, type, buf, len) \
	fuzz_apply_mutation_defer_log(FUZZ_TARGET(target), (type), (buf), (len))

#endif /* FUZZ_H */
