/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * Copyright (C) 2024-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Integrate with the Integrity Digest Cache.
 */

#ifndef _IMA_DIGEST_CACHE_H
#define _IMA_DIGEST_CACHE_H

#include <linux/digest_cache.h>

#define PROVIDER_MEASURE "ima-measure"
#define PROVIDER_APPRAISE "ima-appraise"

#define IMA_DIGEST_CACHE_APPRAISED	0
#define IMA_DIGEST_CACHE_APPRAISED_SIG	1

struct ima_iint_cache;

#ifdef CONFIG_INTEGRITY_DIGEST_CACHE
void ima_digest_cache_set_measured(struct file *file);
bool ima_digest_cache_lookup_measured(struct file *file,
				      struct ima_iint_cache *iint, int pcr);
void ima_digest_cache_set_appraised(struct file *file,
				    struct ima_iint_cache *iint);
u8 ima_digest_cache_lookup_appraised(struct file *file,
				     struct ima_iint_cache *iint);
void ima_digest_cache_check(struct file *file, struct ima_iint_cache *iint);
void ima_digest_cache_put(struct ima_iint_cache *iint);

#else
static inline void ima_digest_cache_set_measured(struct file *file)
{
}

static inline bool ima_digest_cache_lookup_measured(struct file *file,
						    struct ima_iint_cache *iint,
						    int pcr)
{
	return false;
}

static inline void ima_digest_cache_set_appraised(struct file *file,
						  struct ima_iint_cache *iint)
{
}

static inline u8 ima_digest_cache_lookup_appraised(struct file *file,
						   struct ima_iint_cache *iint)
{
	return 0;
}

static inline void ima_digest_cache_check(struct file *file,
					  struct ima_iint_cache *iint)
{
}

static inline void ima_digest_cache_put(struct ima_iint_cache *iint)
{
}

#endif /* CONFIG_INTEGRITY_DIGEST_CACHE */

#endif /* _IMA_DIGEST_CACHE_H */
