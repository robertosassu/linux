// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Integrate IPE with the Integrity Digest Cache.
 */

#include <linux/fsverity.h>
#include <linux/digest_cache.h>

#include "ipe.h"
#include "eval.h"
#include "digest_cache.h"

#define IPE_VERIF_ID	"ipe"

/**
 * struct ipe_digest_list_verif - IPE verification data of a digest list
 * @flags: Properties of the digest list (IPE_DIGEST_LIST_*)
 * @algo: Algorithm of the fs-verity digest (enum hash_algo)
 * @digest: fs-verity digest of the digest list
 */
struct ipe_digest_list_verif {
	u8 flags;
	u8 algo;
	u8 digest[FS_VERITY_MAX_DIGEST_SIZE];
} __packed;

/**
 * ipe_digest_cache_set_verif - Set verification data of a digest list
 * @file: Digest list being read by the Integrity Digest Cache
 * @ctx: Evaluation context of the read, allowed by IPE
 *
 * Record in the digest cache being created from @file that IPE allowed the
 * read and, if the digest list is fs-verity enabled, its fs-verity digest and
 * whether its fs-verity builtin signature was verified.
 */
void ipe_digest_cache_set_verif(struct file *file,
				const struct ipe_eval_ctx *const ctx)
{
	struct ipe_digest_list_verif verif = { 0 };
	enum hash_algo algo;

	if (fsverity_get_digest((struct inode *)ctx->ino, verif.digest, NULL,
				&algo)) {
		verif.flags |= BIT(IPE_DIGEST_LIST_FSVERITY);
		verif.algo = algo;
#ifdef CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG
		if (ctx->ipe_inode && ctx->ipe_inode->fs_verity_signed)
			verif.flags |= BIT(IPE_DIGEST_LIST_FSVERITY_SIGNED);
#endif /* CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG */
	}

	/*
	 * Not critical on failure: the digests in this digest list will be
	 * considered as not found.
	 */
	digest_cache_verif_set(file, IPE_VERIF_ID, &verif, sizeof(verif),
			       GFP_KERNEL);
}
