// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Copyright (C) 2024-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Integrate with the Integrity Digest Cache.
 */

#include "ima.h"

/**
 * ima_digest_cache_set_measured - Set digest cache as measured
 * @file: File being evaluated (digest list)
 *
 * Set the digest cache as measured, since the digest list the digest cache
 * is created from was measured.
 */
void ima_digest_cache_set_measured(struct file *file)
{
	bool measured = true;

	/*
	 * If it fails, it is not critical, IMA will fall back to
	 * measurement without a digest cache.
	 */
	(void)digest_cache_verif_set(file, PROVIDER_MEASURE, &measured,
				     sizeof(measured), GFP_KERNEL);
}

/**
 * ima_digest_cache_lookup - Lookup digest in a digest cache
 * @file: File being evaluated
 * @iint: Inode integrity metadata
 *
 * Lookup the file digest with the Integrity Digest Cache, if the digest is
 * collected and stored in the inode integrity metadata, and choose content or
 * fsverity as digest type depending on the IMA_VERITY_REQUIRED iint flag.
 *
 * Set the serial of the found digest cache in the inode integrity metadata.
 */
static void ima_digest_cache_lookup(struct file *file,
				    struct ima_iint_cache *iint)
{
	enum digest_cache_types digest_type = DIGEST_CACHE_TYPE_CONTENT;

	if (iint->flags & IMA_VERITY_REQUIRED)
		digest_type = DIGEST_CACHE_TYPE_FSVERITY;

	if (!iint->digest_cache_serial && (iint->flags & IMA_COLLECTED))
		iint->digest_cache_serial = digest_cache_lookup_digest(file,
							iint->ima_hash->digest,
							iint->ima_hash->algo,
							digest_type);
}

/**
 * ima_digest_cache_lookup_measured - Lookup digest in measured digest cache
 * @file: File being evaluated
 * @iint: Inode integrity metadata
 * @pcr: PCR to extend
 *
 * Lookup the file digest by calling ima_digest_cache_lookup(). Then, check if
 * the digest cache is marked as measured and update the mask of PCRs dedicated
 * to the digest cache in the inode integrity metadata.
 *
 * Return: True if the file digest is found and the digest list is measured,
 *         false otherwise.
 */
bool ima_digest_cache_lookup_measured(struct file *file,
				      struct ima_iint_cache *iint, int pcr)
{
	bool measured;
	int ret;

	ima_digest_cache_lookup(file, iint);

	ret = digest_cache_verif_read(iint->digest_cache_serial,
				      PROVIDER_MEASURE, &measured,
				      sizeof(measured), 0);
	if (ret != sizeof(measured) || !measured)
		return false;

	iint->measured_pcrs_cache |= BIT(pcr);
	return true;
}

/**
 * ima_digest_cache_set_appraised - Set digest cache as appraised
 * @file: File being evaluated (digest list)
 * @iint: Inode integrity metadata
 *
 * Set the digest cache as appraised, and if appraisal was done with a
 * signature.
 */
void ima_digest_cache_set_appraised(struct file *file,
				    struct ima_iint_cache *iint)
{
	u8 appraise_mask = BIT(IMA_DIGEST_CACHE_APPRAISED);

	if (test_bit(IMA_DIGSIG, &iint->atomic_flags))
		appraise_mask |= BIT(IMA_DIGEST_CACHE_APPRAISED_SIG);

	/*
	 * If it fails, it is not critical, IMA will fall back to
	 * appraisal without a digest cache.
	 */
	(void)digest_cache_verif_set(file, PROVIDER_APPRAISE, &appraise_mask,
				     sizeof(appraise_mask), GFP_KERNEL);
}

/**
 * ima_digest_cache_lookup_appraised - Lookup digest in appraised digest cache
 * @file: File being evaluated
 * @iint: Inode integrity metadata
 *
 * Lookup the file digest by calling ima_digest_cache_lookup(). Then, check
 * if the digest cache is marked as appraised and return the digest cache
 * appraisal mask from the digest cache.
 *
 * Return: The digest cache appraisal mask on success, zero otherwise.
 */
u8 ima_digest_cache_lookup_appraised(struct file *file,
				     struct ima_iint_cache *iint)
{
	u8 appraise_mask = 0;
	int ret;

	ima_digest_cache_lookup(file, iint);

	ret = digest_cache_verif_read(iint->digest_cache_serial,
				      PROVIDER_APPRAISE, &appraise_mask,
				      sizeof(appraise_mask), 0);
	if (ret != sizeof(appraise_mask) || !appraise_mask)
		return 0;

	return appraise_mask;
}

/**
 * ima_digest_cache_check - Check if digest cache must be revalidated
 * @file: File being evaluated
 * @iint: Inode integrity metadata
 *
 * Check if the digest cache with serial in the inode integrity metadata must be
 * revalidated. If it must be revalidated, clear the PCRs in
 * iint->measured_pcrs that were set due to matching a digest in a digest cache,
 * clear the digest cache serial and PCR mask, and reset the cache appraisal
 * results.
 */
void ima_digest_cache_check(struct file *file, struct ima_iint_cache *iint)
{
	enum digest_cache_types digest_type = DIGEST_CACHE_TYPE_CONTENT;

	if (iint->flags & IMA_VERITY_REQUIRED)
		digest_type = DIGEST_CACHE_TYPE_FSVERITY;

	if (!iint->digest_cache_serial ||
	    !digest_cache_lookup_revalidate(file, iint->ima_hash->algo,
					    digest_type,
					    iint->digest_cache_serial, false))
		return;

	iint->measured_pcrs &= ~iint->measured_pcrs_cache;
	iint->flags &= ~(IMA_APPRAISE | IMA_APPRAISED |
			 IMA_APPRAISE_SUBMASK | IMA_APPRAISED_SUBMASK |
			 IMA_NONACTION_RULE_FLAGS);

	ima_digest_cache_put(iint);
}

/**
 * ima_digest_cache_put - Put digest cache
 * @iint: Inode integrity metadata
 *
 * Discard the digest cache serial stored in the inode integrity metadata,
 * and clear measured_pcrs_cache.
 */
void ima_digest_cache_put(struct ima_iint_cache *iint)
{
	iint->digest_cache_serial = 0;
	iint->measured_pcrs_cache = 0;
}
