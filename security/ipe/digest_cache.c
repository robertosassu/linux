// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Integrate IPE with the Integrity Digest Cache.
 */

#include <linux/rcupdate.h>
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

/**
 * ipe_policy_uses_digest_cache - Check if the active policy needs lookups
 *
 * Return: True if the active policy has digest cache properties, false
 *	   otherwise.
 */
static bool ipe_policy_uses_digest_cache(void)
{
	struct ipe_policy *pol;
	bool used = false;

	rcu_read_lock();
	pol = rcu_dereference(ipe_active_policy);
	if (pol)
		used = pol->parsed->digest_cache_used;
	rcu_read_unlock();

	return used;
}

/**
 * ipe_digest_cache_build_ctx - Search the fs-verity digest of a file
 * @ctx: Evaluation context being built
 *
 * Search the fs-verity digest of the file being evaluated and, if it is
 * found in a digest cache with IPE verification data, copy the latter to
 * @ctx.
 *
 * Must be called with a file, in process context, outside RCU, and without
 * holding the inode lock of the file or mmap_lock.
 */
void ipe_digest_cache_build_ctx(struct ipe_eval_ctx *ctx)
{
	u8 digest[FS_VERITY_MAX_DIGEST_SIZE];
	struct ipe_digest_list_verif verif;
	enum hash_algo algo;
	ssize_t ret;
	u64 serial;

	/*
	 * mmap_lock is held in file_mprotect. Also, digests of digest lists
	 * are not searched in digest caches.
	 */
	if (ctx->hook == IPE_HOOK_MPROTECT || ctx->op == IPE_OP_DIGEST_LIST)
		return;

	if (!ipe_policy_uses_digest_cache())
		return;

	if (!fsverity_get_digest((struct inode *)ctx->ino, digest, NULL, &algo))
		return;

	serial = digest_cache_lookup_digest((struct file *)ctx->file, digest,
					    algo, DIGEST_CACHE_TYPE_FSVERITY);
	if (!serial)
		return;

	/*
	 * Fails if IPE did not allow reading the digest list, or if the digest
	 * cache was freed meanwhile, handled as not found.
	 */
	ret = digest_cache_verif_read(serial, IPE_VERIF_ID, &verif,
				      sizeof(verif), 0);
	if (ret != sizeof(verif))
		return;

	if ((verif.flags & BIT(IPE_DIGEST_LIST_FSVERITY)) &&
	    verif.algo >= HASH_ALGO__LAST)
		return;

	ctx->dlist.found = true;
	ctx->dlist.flags = verif.flags;
	ctx->dlist.algo = verif.algo;
	memcpy(ctx->dlist.digest, verif.digest, sizeof(ctx->dlist.digest));
}
