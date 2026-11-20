// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the eBPF kfuncs of the Integrity Digest Cache.
 */

#define pr_fmt(fmt) "digest_cache: "fmt
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/capability.h>
#include <linux/string.h>

#include "internal.h"

/*
 * Verification data set by eBPF programs must use this prefix, so that they
 * cannot forge the ones of in-kernel Integrity Providers (e.g. IMA).
 */
#define BPF_VERIF_ID_PREFIX "bpf-"

/**
 * bpf_verif_id_writable - Check if verification data can be set by eBPF
 * @verif_id: Verifier ID
 *
 * Return: True if @verif_id starts with BPF_VERIF_ID_PREFIX, false otherwise.
 */
static bool bpf_verif_id_writable(const char *verif_id)
{
	return !strncmp(verif_id, BPF_VERIF_ID_PREFIX,
			sizeof(BPF_VERIF_ID_PREFIX) - 1);
}

__bpf_kfunc_start_defs();

/**
 * bpf_digest_cache_lookup_digest - Search a digest
 * @file: File descriptor of the inode whose digest is looked up
 * @digest: Digest to search
 * @digest__sz: Size of @digest
 * @algo: Algorithm of the digest (enum hash_algo)
 * @type: Digest type (enum digest_cache_types)
 *
 * Call digest_cache_lookup_digest() after validating the arguments.
 *
 * Return: The serial of the digest cache where the digest was found, zero
 *	   otherwise.
 */
__bpf_kfunc u64 bpf_digest_cache_lookup_digest(struct file *file,
					       const u8 *digest, u32 digest__sz,
					       u32 algo, u32 type)
{
	if (algo >= HASH_ALGO__LAST || type >= DIGEST_CACHE_TYPE__LAST)
		return 0;

	if (digest__sz != hash_digest_size[algo])
		return 0;

	return digest_cache_lookup_digest(file, digest, algo, type);
}

/**
 * bpf_digest_cache_lookup_revalidate - Check if a lookup must be redone
 * @file: File descriptor of the inode whose digest was looked up
 * @algo: Algorithm of the digest (enum hash_algo)
 * @type: Digest type (enum digest_cache_types)
 * @serial: Serial returned by bpf_digest_cache_lookup_digest()
 * @check_path: Whether to check that the digest cache path still resolves
 *
 * Call digest_cache_lookup_revalidate(). A cached verdict based on @algo,
 * @type and @serial is still valid if this function returns false.
 *
 * Return: True if the lookup must be redone (also if @serial is zero), false
 *	   otherwise.
 */
__bpf_kfunc bool bpf_digest_cache_lookup_revalidate(struct file *file,
						    u32 algo, u32 type,
						    u64 serial,
						    bool check_path)
{
	if (algo >= HASH_ALGO__LAST || type >= DIGEST_CACHE_TYPE__LAST)
		return true;

	return digest_cache_lookup_revalidate(file, algo, type, serial,
					      check_path);
}

/**
 * bpf_digest_cache_verif_read - Read verification data of a digest cache
 * @serial: Serial returned by bpf_digest_cache_lookup_digest()
 * @verif_id__str: Verifier ID
 * @buf: Buffer data are copied to
 * @buf__sz: Size of @buf
 * @offset: Offset in the verification data
 *
 * Any verifier ID can be read, including the ones of in-kernel providers.
 *
 * Return: Number of bytes read on success, a negative value otherwise
 *	   (-ENOENT if the digest cache does not exist anymore).
 */
__bpf_kfunc s64 bpf_digest_cache_verif_read(u64 serial,
					    const char *verif_id__str,
					    void *buf, u32 buf__sz, u32 offset)
{
	return digest_cache_verif_read(serial, verif_id__str, buf, buf__sz,
				       offset);
}

/**
 * bpf_digest_cache_verif_set - Set verification data of a digest list
 * @file: Digest list file descriptor opened by the Integrity Digest Cache
 * @verif_id__str: Verifier ID (must start with BPF_VERIF_ID_PREFIX)
 * @data: Verification data
 * @data__sz: Size of @data
 *
 * Let an eBPF program act as Integrity Provider, e.g. from the
 * kernel_post_read_file LSM hook with READING_DIGEST_LIST.
 *
 * Return: Zero on success, a negative value otherwise.
 */
__bpf_kfunc int bpf_digest_cache_verif_set(struct file *file,
					   const char *verif_id__str,
					   const void *data, u32 data__sz)
{
	if (!bpf_verif_id_writable(verif_id__str))
		return -EPERM;

	return digest_cache_verif_set(file, verif_id__str, data, data__sz,
				      GFP_KERNEL);
}

/**
 * bpf_digest_cache_reset_all - Reset all digest caches
 *
 * Call digest_cache_reset_all(), to let an eBPF security module force the
 * revalidation of the digest caches after a policy change. It must be called
 * after the policy change is visible (e.g. after updating the policy maps).
 */
__bpf_kfunc void bpf_digest_cache_reset_all(void)
{
	digest_cache_reset_all();
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(digest_cache_kfunc_ids)
BTF_ID_FLAGS(func, bpf_digest_cache_lookup_digest, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_digest_cache_lookup_revalidate, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_digest_cache_verif_read)
BTF_ID_FLAGS(func, bpf_digest_cache_verif_set, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_digest_cache_reset_all, KF_SLEEPABLE)
BTF_KFUNCS_END(digest_cache_kfunc_ids)

/* LSM hooks called with mmap_lock held. */
BTF_SET_START(digest_cache_mmap_lock_hooks)
BTF_ID(func, bpf_lsm_file_mprotect)
BTF_SET_END(digest_cache_mmap_lock_hooks)

/* Kfuncs that take dig_mutex and might walk paths or read files. */
BTF_SET_START(digest_cache_lookup_kfuncs)
BTF_ID(func, bpf_digest_cache_lookup_digest)
BTF_ID(func, bpf_digest_cache_lookup_revalidate)
BTF_SET_END(digest_cache_lookup_kfuncs)

/* Kfuncs also allowed to syscall programs. */
BTF_SET_START(digest_cache_syscall_kfuncs)
BTF_ID(func, bpf_digest_cache_reset_all)
BTF_SET_END(digest_cache_syscall_kfuncs)

/* Kfuncs requiring CAP_SYS_ADMIN, like changing the default path. */
BTF_SET_START(digest_cache_admin_kfuncs)
BTF_ID(func, bpf_digest_cache_reset_all)
BTF_SET_END(digest_cache_admin_kfuncs)

/**
 * digest_cache_kfunc_filter - Filter the kfuncs by program type and LSM hook
 * @prog: eBPF program
 * @kfunc_id: Kfunc BTF ID
 *
 * Allow the kfuncs to LSM programs, and bpf_digest_cache_reset_all() also to
 * syscall programs, so that the user space loader of an eBPF security module
 * can reset the digest caches after updating the policy maps. Also, do not
 * allow the lookup kfuncs to LSM programs attached to hooks called with
 * mmap_lock held, since the lookup might take locks which are taken before
 * mmap_lock elsewhere (e.g. directory locks during the path walk), causing a
 * lock inversion.
 *
 * Finally, allow bpf_digest_cache_reset_all() only if the loader has
 * CAP_SYS_ADMIN, like for changing the default path. The filter is called
 * when the program is loaded, in the context of the loader.
 *
 * Return: Zero if allowed, -EACCES otherwise.
 */
static int digest_cache_kfunc_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!btf_id_set8_contains(&digest_cache_kfunc_ids, kfunc_id))
		return 0;

	/* Checked at load time, in the context of the loader. */
	if (btf_id_set_contains(&digest_cache_admin_kfuncs, kfunc_id) &&
	    !capable(CAP_SYS_ADMIN))
		return -EACCES;

	if (prog->type == BPF_PROG_TYPE_SYSCALL &&
	    btf_id_set_contains(&digest_cache_syscall_kfuncs, kfunc_id))
		return 0;

	if (prog->type != BPF_PROG_TYPE_LSM)
		return -EACCES;

	if (btf_id_set_contains(&digest_cache_lookup_kfuncs, kfunc_id) &&
	    btf_id_set_contains(&digest_cache_mmap_lock_hooks,
				prog->aux->attach_btf_id))
		return -EACCES;

	return 0;
}

static const struct btf_kfunc_id_set digest_cache_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &digest_cache_kfunc_ids,
	.filter = digest_cache_kfunc_filter,
};

/**
 * digest_cache_bpf_init - Register the kfuncs
 *
 * Register the kfuncs for LSM and syscall programs. The filter restricts
 * syscall programs to bpf_digest_cache_reset_all().
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int __init digest_cache_bpf_init(void)
{
	int ret;

	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_LSM,
					&digest_cache_kfunc_set);
	if (ret < 0)
		return ret;

	return register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL,
					 &digest_cache_kfunc_set);
}

late_initcall(digest_cache_bpf_init);
