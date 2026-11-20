/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Integrate IPE with the Integrity Digest Cache.
 */

#ifndef _IPE_DIGEST_CACHE_H
#define _IPE_DIGEST_CACHE_H

#include <linux/fs.h>

#include "eval.h"

/* Properties of a digest list, recorded in the IPE verification data. */
/* fs-verity enabled, fs-verity digest recorded. */
#define IPE_DIGEST_LIST_FSVERITY		0
/* fs-verity builtin signature verified. */
#define IPE_DIGEST_LIST_FSVERITY_SIGNED	1

#ifdef CONFIG_IPE_PROP_DIGEST_CACHE
void ipe_digest_cache_set_verif(struct file *file,
				const struct ipe_eval_ctx *const ctx);
void ipe_digest_cache_build_ctx(struct ipe_eval_ctx *ctx);
bool ipe_digest_cache_reset_needed(const struct ipe_policy *old,
				   const struct ipe_policy *new);
void ipe_digest_cache_reset(void);
#else
static inline void
ipe_digest_cache_set_verif(struct file *file,
			   const struct ipe_eval_ctx *const ctx)
{
}

static inline void ipe_digest_cache_build_ctx(struct ipe_eval_ctx *ctx)
{
}

static inline bool
ipe_digest_cache_reset_needed(const struct ipe_policy *old,
			      const struct ipe_policy *new)
{
	return false;
}

static inline void ipe_digest_cache_reset(void)
{
}
#endif /* CONFIG_IPE_PROP_DIGEST_CACHE */

#endif /* _IPE_DIGEST_CACHE_H */
