// SPDX-License-Identifier: GPL-3.0
/*
 * squfs_vfs_ro: read-only kernel VFS for SQUFS01 volumes with metadata
 * revision 1 (Increment R1-R2-05, "ЭТАП 1.Б").
 *
 * On-disk contract (docs/SQUFS01-FORMAT.ru.md §1-10, ADR-109):
 *   superblock (primary @0, backup @64K; SECDED + CRC32C + Streebog-256
 *   over [0..160)), WAL area (ignored on a read-only mount: only fully
 *   applied transactions may be present), QNXBM01 bitmap, fixed inode table
 *   (256-byte records, 8 direct 64K extents, per-record Streebog-256),
 *   QNXDIR01 directories (8K quanta, packed entries with Streebog-256 name
 *   hashes, all-zero quanta read as empty per lazy formatting).
 *
 * Semantics mirror the user-space reference (src/squfs_fs.cpp,
 * src/squfs_dir.cpp, src/squfs_image.cpp, src/squfs_meta.cpp): any
 * checksum/magic/geometry mismatch is -EIO, a missing name is -ENOENT,
 * resolving through a non-directory is -ENOTDIR, and every mutating path
 * is refused with -EROFS (the superblock is forced to SB_RDONLY).
 *
 * Streebog-256 comes from the kernel crypto API ("streebog256", provided
 * by the streebog_generic module). The kernel emits the canonical RFC 6986
 * byte order; the on-disk SQUFS format stores digests in the squfs::streebog256
 * representation (the wrapper in src/squfs_crypto.cpp reverses libgcrypt's
 * native output — see the M1/M2 vectors asserted by tests/test_streebog.cpp).
 * squfs_ro reverses every kernel digest before comparing it with on-disk
 * bytes, and verifies the raw kernel output against the RFC 6986 empty-message
 * known-answer vector on every mount.
 *
 * Disposable-VM scope: registers a block-device filesystem type "squfs_ro",
 * never writes to the device.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/seq_file.h>
#include <linux/blkdev.h>
#include <linux/buffer_head.h>
#include <linux/fs_context.h>
#include <linux/pagemap.h>
#include <linux/highmem.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/statfs.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/crypto.h>
#include <crypto/hash.h>

#define SQUFS_Q_BYTES        8192u
#define SQUFS_EXT_BYTES      65536u
#define SQUFS_Q_PER_EXT      (SQUFS_EXT_BYTES / SQUFS_Q_BYTES)
#define SQUFS_SB_BYTES       2048u
#define SQUFS_SB_PRIM_OFF    0ull
#define SQUFS_SB_BAK_OFF     65536ull
#define SQUFS_WAL_OFF        131072ull
#define SQUFS_WAL_QUANTA     64u
#define SQUFS_META_OFF       655360ull
#define SQUFS_MIN_TOTAL      (SQUFS_META_OFF + 8ull * SQUFS_EXT_BYTES)
#define SQUFS_MAX_EXTENTS    8u
#define SQUFS_INODE_BYTES    256u
#define SQUFS_INODES_PER_Q   (SQUFS_Q_BYTES / SQUFS_INODE_BYTES)
#define SQUFS_MAX_NAME       255u
#define SQUFS_DIR_HDR_BYTES  128u
#define SQUFS_DIR_DATA_BYTES (SQUFS_Q_BYTES - SQUFS_DIR_HDR_BYTES)
#define SQUFS_MAX_FILE_BYTES (SQUFS_MAX_EXTENTS * SQUFS_EXT_BYTES)
#define SQUFS_VFS_MAGIC      0x53465153u /* "SQFS": f_type for statfs */
#define SQUFS_ROOT_INO       1u
#define SQUFS_EXT_NONE       0xffffffffu
#define SQUFS_ENT_F_REG      1u
#define SQUFS_ENT_F_DIR      2u

/* RFC 6986 §10: Streebog-256 of the empty message. */
static const u8 squfs_streebog256_empty[32] = {
	0x3f, 0x53, 0x9a, 0x21, 0x3e, 0x97, 0xc8, 0x02,
	0xcc, 0x22, 0x9d, 0x47, 0x4c, 0x6a, 0xa3,
	0x2a, 0x82, 0x5a, 0x36, 0x0b, 0x2a, 0x93,
	0x3a, 0x94, 0x9f, 0xd9, 0x25, 0x20, 0x8d, 0x9c,
	0xe1, 0xbb,
};

struct squfs_meta_layout {
	__le32 meta_rev;
	__le32 inode_count;
	__le32 bitmap_quanta;
	__le32 inode_quanta;
	__le32 flags;
	__le32 reserved[3];
};

struct squfs_superblock {
	__u8   magic[8];
	__le32 version;
	__le32 quantum_bytes;
	__le32 extent_bytes;
	__le32 header_crc32c;
	__u8   uuid[16];
	__le64 total_bytes;
	__le64 wal_offset;
	__le32 wal_quanta;
	__le32 reserved0;
	__le64 data_offset;
	__le64 extent_count;
	char   label[32];
	__le32 seq;
	struct squfs_meta_layout meta; /* offset 116 */
	__u8   secded;                 /* offset 148 */
	__u8   reserved1[11];
	__u8   streebog256[32];        /* offset 160 */
	__u8   reserved2[SQUFS_SB_BYTES - 192];
};

struct squfs_inode {
	__le32 state;
	__le32 mode;
	__le32 uid;
	__le32 gid;
	__le64 size;
	__le64 atime;
	__le64 mtime;
	__le64 ctime;
	__le32 nlink;
	__le32 extent_count;
	__le32 extents[SQUFS_MAX_EXTENTS];
	__u8   streebog256[32];
	__u8   reserved[136];
};

struct squfs_dir_quantum {
	__u8   magic[8];
	__le32 version;
	__le32 flags;
	__le64 ino;
	__le32 entry_count;
	__le32 used_bytes;
	__u8   streebog256[32];
	__u8   reserved[64];
	__u8   entries[SQUFS_DIR_DATA_BYTES];
};

struct squfs_direntry_head {
	__le32 ino;
	__le16 name_len;
	__le16 flags;
	__u8   name_hash[32];
};

struct squfs_sb_info {
	struct crypto_shash *tfm;
	__u64 data_offset;
	__u64 extent_count;
	__u64 inode_base; /* absolute offset of the inode table */
	__u32 inode_count;
	__u32 inode_quanta;
	__u32 inode_used;
	__u32 used_backup;
	__u8  uuid[16];
	char  label[33];
};

struct squfs_inode_info {
	struct inode vfs_inode;
	struct squfs_inode raw; /* validated on-disk copy */
};

static struct kmem_cache *squfs_inode_cachep;

static const struct inode_operations squfs_dir_inode_operations;
static const struct inode_operations squfs_file_inode_operations;
static const struct file_operations squfs_dir_operations;
static const struct file_operations squfs_file_operations;
static const struct address_space_operations squfs_address_operations;
static const struct super_operations squfs_super_operations;
static struct inode *squfs_alloc_inode(struct super_block *sb);
static void squfs_destroy_inode(struct inode *inode);

static inline struct squfs_inode_info *SQUFS_I(struct inode *inode)
{
	return container_of(inode, struct squfs_inode_info, vfs_inode);
}

/* ------------------------------------------------------------------ */
/* CRC32C (Castagnoli, reflected, init/xorout 0xffffffff) — software,  */
/* bit-for-bit identical to squfs::crc32c (src/squfs_crypto.cpp).      */
/* ------------------------------------------------------------------ */
static u32 squfs_crc32c_tab[256];

static void squfs_crc32c_init(void)
{
	u32 i, k, c;

	for (i = 0; i < 256; i++) {
		c = i;
		for (k = 0; k < 8; k++)
			c = (c & 1) ? (0x82f63b78u ^ (c >> 1)) : (c >> 1);
		squfs_crc32c_tab[i] = c;
	}
}

static u32 squfs_crc32c(const void *data, size_t len)
{
	const u8 *p = data;
	u32 crc = 0xffffffffu;

	while (len--)
		crc = squfs_crc32c_tab[(crc ^ *p++) & 0xff] ^ (crc >> 8);
	return ~crc;
}

/* SECDED-32: Hamming(39,32) per 32-bit little-endian word, XOR-folded over
 * the body — bit-for-bit port of squfs::secded_encode/secded_block_fold
 * (src/squfs_crypto.cpp; ADR c2c6a98 replaced the legacy byte-parity fold).
 * The on-disk `secded` byte is the fold of the per-word code bytes stored in
 * secded_words[]; equality of the fold is the fast reject, CRC32C +
 * Streebog-256 over [0..160) are the strong checks. */
static int squfs_parity32(u32 v)
{
	v ^= v >> 16;
	v ^= v >> 8;
	v ^= v >> 4;
	v ^= v >> 2;
	v ^= v >> 1;
	return v & 1;
}

/* 1-based codeword position of data bit i, skipping check positions 1,2,4,8,16,32. */
static int squfs_secded_data_position(int i)
{
	int pos = i + 1;
	int k;

	for (k = 0; k < 6; k++)
		if ((1 << k) <= pos)
			pos++;
	return pos;
}

static u8 squfs_secded_encode_word(u32 data)
{
	u8 check6 = 0;
	int ov;
	int i, j;

	for (j = 0; j < 6; j++) {
		int par = 0;

		for (i = 0; i < 32; i++)
			if (squfs_secded_data_position(i) & (1 << j))
				par ^= (data >> i) & 1;
		check6 |= (u8)(par << j);
	}
	ov = squfs_parity32(data);
	for (j = 0; j < 6; j++)
		ov ^= (check6 >> j) & 1;
	return (u8)(check6 | (ov << 6));
}

static u8 squfs_secded32_encode(const u8 *data, size_t len)
{
	u8 fold = 0;
	size_t w;

	for (w = 0; w < len / 4; w++) {
		u32 v;

		memcpy(&v, data + 4 * w, 4);
		fold ^= squfs_secded_encode_word(v);
	}
	return fold;
}

/* Raw kernel Streebog-256 one-shot (canonical RFC 6986 byte order). */
static int squfs_hash_raw(struct crypto_shash *tfm, const void *data,
			  unsigned int len, u8 out[32])
{
	SHASH_DESC_ON_STACK(desc, tfm);
	int ret;

	desc->tfm = tfm;
	ret = crypto_shash_digest(desc, data, len, out);
	shash_desc_zero(desc);
	return ret;
}

/*
 * On-disk representation: SQUFS volumes seal every structure with
 * squfs::streebog256 (src/squfs_crypto.cpp), whose output is the byte
 * reversal of the kernel's canonical digest (libgcrypt 1.10 emits canonical
 * order; the wrapper reverses it — see tests/test_streebog.cpp M1/M2). The
 * kernel shash emits canonical order, so reverse its output to compare with
 * on-disk bytes. Verified end-to-end by the VM trials (superblock, inode
 * records, directory quanta, name hashes).
 */
static int squfs_hash(struct crypto_shash *tfm, const void *data,
		      unsigned int len, u8 out[32])
{
	u8 raw[32];
	int i;
	int ret;

	ret = squfs_hash_raw(tfm, data, len, raw);
	if (ret != 0)
		return ret;
	for (i = 0; i < 32; i++)
		out[i] = raw[31 - i];
	return 0;
}

/* Streebog-256 over a directory quantum with its checksum field zeroed
 * (streaming: no 8 KiB stack copy). Output is reversed into the on-disk
 * squfs::streebog256 representation, like every other squfs_hash caller.
 */
static int squfs_hash_quantum(struct crypto_shash *tfm, const u8 *buf,
			      u8 out[32])
{
	static const u8 zero[32] = { 0 };
	const unsigned int hoff =
		offsetof(struct squfs_dir_quantum, streebog256);
	u8 raw[32];
	SHASH_DESC_ON_STACK(desc, tfm);
	int ret;
	int i;

	desc->tfm = tfm;
	ret = crypto_shash_init(desc);
	if (ret == 0)
		ret = crypto_shash_update(desc, buf, hoff);
	if (ret == 0)
		ret = crypto_shash_update(desc, zero, 32);
	if (ret == 0)
		ret = crypto_shash_update(desc, buf + hoff + 32,
					  SQUFS_Q_BYTES - hoff - 32);
	if (ret == 0)
		ret = crypto_shash_final(desc, raw);
	shash_desc_zero(desc);
	if (ret != 0)
		return ret;
	for (i = 0; i < 32; i++)
		out[i] = raw[31 - i];
	return 0;
}

/* ------------------------------------------------------------------ */
/* Block layer helpers.                                                */
/* ------------------------------------------------------------------ */
static int squfs_read_quantum(struct super_block *sb, __u64 offset,
			      u8 out[SQUFS_Q_BYTES])
{
	const unsigned int bbits = sb->s_blocksize_bits;
	const unsigned int bsize = sb->s_blocksize;
	unsigned int copied = 0;

	while (copied < SQUFS_Q_BYTES) {
		struct buffer_head *bh;
		sector_t block = (sector_t)((offset + copied) >> bbits);
		unsigned int within = (offset + copied) & (bsize - 1);
		unsigned int chunk = min(bsize - within, SQUFS_Q_BYTES - copied);

		bh = sb_bread(sb, block);
		if (!bh)
			return -EIO;
		memcpy(out + copied, bh->b_data + within, chunk);
		brelse(bh);
		copied += chunk;
	}
	return 0;
}

static bool squfs_quantum_all_zero(const u8 *buf)
{
	unsigned int i;
	u8 acc = 0;

	for (i = 0; i < SQUFS_Q_BYTES; i++)
		acc |= buf[i];
	return acc == 0;
}

/* ------------------------------------------------------------------ */
/* Superblock validation (mirrors validate_sb in src/squfs_image.cpp). */
/* ------------------------------------------------------------------ */
enum squfs_sb_status {
	SQUFS_SB_OK = 0,
	SQUFS_SB_CORRUPT,
	SQUFS_SB_BAD_VERSION,
	SQUFS_SB_BAD_GEOMETRY,
};

static int squfs_validate_sb(const struct squfs_superblock *sb,
			     struct crypto_shash *tfm, __u64 file_bytes)
{
	u8 buf[192];
	u8 body[20 + 124];
	u8 secded, hash[32];
	u32 crc;
	__u64 data_off;

	if (memcmp(sb->magic, "SQUFS01", 8) != 0)
		return SQUFS_SB_CORRUPT;
	if (le32_to_cpu(sb->version) != 1)
		return SQUFS_SB_BAD_VERSION;
	if (le32_to_cpu(sb->quantum_bytes) != SQUFS_Q_BYTES ||
	    le32_to_cpu(sb->extent_bytes) != SQUFS_EXT_BYTES)
		return SQUFS_SB_BAD_GEOMETRY;
	if (le64_to_cpu(sb->total_bytes) != file_bytes ||
	    file_bytes < SQUFS_MIN_TOTAL ||
	    (file_bytes % SQUFS_EXT_BYTES) != 0)
		return SQUFS_SB_BAD_GEOMETRY;
	if (le64_to_cpu(sb->wal_offset) != SQUFS_WAL_OFF ||
	    le32_to_cpu(sb->wal_quanta) != SQUFS_WAL_QUANTA)
		return SQUFS_SB_BAD_GEOMETRY;
	if (le32_to_cpu(sb->meta.meta_rev) != 1)
		return SQUFS_SB_BAD_VERSION;

	/* Metadata revision 1 geometry (FORMAT §1, §2). */
	if (le32_to_cpu(sb->meta.inode_count) < 2 ||
	    le32_to_cpu(sb->meta.bitmap_quanta) < 8 ||
	    (le32_to_cpu(sb->meta.bitmap_quanta) % 8) != 0 ||
	    le32_to_cpu(sb->meta.inode_quanta) < 8 ||
	    (le32_to_cpu(sb->meta.inode_quanta) % 8) != 0)
		return SQUFS_SB_BAD_GEOMETRY;
	data_off = SQUFS_META_OFF +
		(__u64)(le32_to_cpu(sb->meta.bitmap_quanta) +
			le32_to_cpu(sb->meta.inode_quanta)) * SQUFS_Q_BYTES;
	if (le64_to_cpu(sb->data_offset) != data_off ||
	    (le64_to_cpu(sb->data_offset) % SQUFS_EXT_BYTES) != 0 ||
	    le64_to_cpu(sb->data_offset) >= file_bytes)
		return SQUFS_SB_BAD_GEOMETRY;
	if (le64_to_cpu(sb->extent_count) !=
	    (file_bytes - le64_to_cpu(sb->data_offset)) / SQUFS_EXT_BYTES)
		return SQUFS_SB_BAD_GEOMETRY;
	if ((__u64)le32_to_cpu(sb->meta.inode_quanta) * SQUFS_INODES_PER_Q <
	    le32_to_cpu(sb->meta.inode_count))
		return SQUFS_SB_BAD_GEOMETRY;

	/* Checksums over [0..160): SECDED + CRC32C + Streebog-256. */
	memcpy(buf, sb, sizeof(buf));
	memset(buf + 20, 0, 4);   /* header_crc32c */
	buf[148] = 0;             /* secded */
	memset(buf + 160, 0, 32); /* streebog256 */

	memcpy(body, buf, 20);
	memcpy(body + 20, buf + 24, 124);
	secded = squfs_secded32_encode(body, sizeof(body));
	buf[148] = secded;
	crc = squfs_crc32c(buf, 20) ^ squfs_crc32c(buf + 24, 160 - 24);
	memcpy(buf + 20, &crc, 4);
	if (squfs_hash(tfm, buf, 160, hash) != 0)
		return SQUFS_SB_CORRUPT;

	if (secded != sb->secded)
		return SQUFS_SB_CORRUPT;
	if (crc != le32_to_cpu(sb->header_crc32c))
		return SQUFS_SB_CORRUPT;
	if (memcmp(hash, sb->streebog256, 32) != 0)
		return SQUFS_SB_CORRUPT;
	return SQUFS_SB_OK;
}

/* ------------------------------------------------------------------ */
/* Inode table records (mirrors InodeTable + validate_inode).          */
/* ------------------------------------------------------------------ */
static bool squfs_inode_free(const struct squfs_inode *ino)
{
	static const u8 zero[SQUFS_INODE_BYTES];

	return memcmp(ino, zero, sizeof(*ino)) == 0;
}

static int squfs_validate_inode_rec(struct crypto_shash *tfm,
				    const struct squfs_inode *ino)
{
	struct squfs_inode tmp;
	u8 h[32];

	if (squfs_inode_free(ino))
		return 0; /* free slot: all-zero, no checksum */
	if (le32_to_cpu(ino->state) != 1)
		return -EIO;
	tmp = *ino;
	memset(tmp.streebog256, 0, 32);
	if (squfs_hash(tfm, &tmp, sizeof(tmp), h) != 0)
		return -EIO;
	if (memcmp(h, ino->streebog256, 32) != 0)
		return -EIO;
	return 0;
}

static int squfs_read_inode_rec(struct super_block *sb, __u32 ino_nr,
				struct squfs_inode *out)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	__u64 off;
	struct buffer_head *bh;

	if (ino_nr >= sbi->inode_count)
		return -EIO;
	off = sbi->inode_base +
		(__u64)(ino_nr / SQUFS_INODES_PER_Q) * SQUFS_Q_BYTES +
		(__u64)(ino_nr % SQUFS_INODES_PER_Q) * SQUFS_INODE_BYTES;
	bh = sb_bread(sb, (sector_t)(off >> sb->s_blocksize_bits));
	if (!bh)
		return -EIO;
	memcpy(out, bh->b_data + (off & (sb->s_blocksize - 1)),
	       sizeof(*out));
	brelse(bh);
	return squfs_validate_inode_rec(sbi->tfm, out);
}

/* ------------------------------------------------------------------ */
/* Directory quanta (mirrors Dir::decode_quantum; lazy formatting).    */
/* ------------------------------------------------------------------ */
static int squfs_read_dir_quantum(struct super_block *sb,
				  const struct squfs_inode_info *ci,
				  __u32 linear_q,
				  struct squfs_dir_quantum *out)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	__u32 ext_idx = linear_q / SQUFS_Q_PER_EXT;
	__u32 q_in_ext = linear_q % SQUFS_Q_PER_EXT;
	__u32 ext;
	__u64 off;
	u8 h[32];

	if (ext_idx >= le32_to_cpu(ci->raw.extent_count))
		return -EIO;
	ext = le32_to_cpu(ci->raw.extents[ext_idx]);
	if (ext == SQUFS_EXT_NONE)
		goto empty; /* hole inside the extent list */
	if (ext >= sbi->extent_count)
		return -EIO;
	off = sbi->data_offset + (__u64)ext * SQUFS_EXT_BYTES +
		(__u64)q_in_ext * SQUFS_Q_BYTES;
	if (squfs_read_quantum(sb, off, (__u8 *)out) != 0)
		return -EIO;
	if (squfs_quantum_all_zero((__u8 *)out))
		goto empty; /* lazily formatted: unwritten yet */
	if (memcmp(out->magic, "QNXDIR01", 8) != 0 ||
	    le32_to_cpu(out->version) != 1)
		return -EIO;
	if (le32_to_cpu(out->used_bytes) > SQUFS_DIR_DATA_BYTES)
		return -EIO;
	if (le64_to_cpu(out->ino) != ci->vfs_inode.i_ino)
		return -EIO;
	if (squfs_hash_quantum(sbi->tfm, (const u8 *)out, h) != 0)
		return -EIO;
	if (memcmp(h, out->streebog256, 32) != 0)
		return -EIO;
	return 0;

empty:
	memset(out, 0, sizeof(*out));
	return 0;
}

static unsigned int squfs_direntry_total(unsigned int name_len)
{
	return (sizeof(struct squfs_direntry_head) + name_len + 7u) & ~7u;
}

/*
 * Validate and walk the entries of one decoded quantum starting at *pos.
 * emit() may return non-zero to stop the walk early (lookup hit, full
 * dir_emit ring); *pos is then left at the offset of the entry where the
 * walk stopped. Returns 0 when every entry was consumed, 1 on early stop,
 * -EIO on structural corruption. emit == NULL validates without emitting.
 */
static int squfs_walk_quantum(const struct squfs_dir_quantum *q,
			      unsigned int *pos,
			      int (*emit)(const struct squfs_direntry_head *h,
					  const char *name, void *arg),
			      void *arg)
{
	unsigned int used = le32_to_cpu(q->used_bytes);
	unsigned int off = *pos;

	while (off < used) {
		struct squfs_direntry_head h;
		const char *name;
		unsigned int total;

		if (used - off < sizeof(h))
			return -EIO;
		memcpy(&h, q->entries + off, sizeof(h));
		if (le16_to_cpu(h.name_len) == 0 ||
		    used - off - sizeof(h) < le16_to_cpu(h.name_len))
			return -EIO;
		total = squfs_direntry_total(le16_to_cpu(h.name_len));
		if (off + total > SQUFS_DIR_DATA_BYTES)
			return -EIO;
		if (emit) {
			name = (const char *)q->entries + off + sizeof(h);
			if (emit(&h, name, arg) != 0) {
				*pos = off;
				return 1;
			}
		}
		off += total;
	}
	*pos = off;
	return 0;
}

struct squfs_lookup_arg {
	const u8 *want_hash; /* Streebog-256 of the wanted name */
	const char *want_name;
	unsigned int want_len;
	__u32 ino;
};

static int squfs_lookup_emit(const struct squfs_direntry_head *h,
			     const char *name, void *arg_)
{
	struct squfs_lookup_arg *arg = arg_;

	if (le16_to_cpu(h->name_len) != arg->want_len)
		return 0;
	if (memcmp(h->name_hash, arg->want_hash, 32) != 0)
		return 0;
	if (memcmp(name, arg->want_name, arg->want_len) != 0)
		return 0;
	arg->ino = le32_to_cpu(h->ino);
	return 1;
}

/* Scan all quanta of a directory for a name (hash first, then bytes). */
static int squfs_dir_lookup(struct inode *dir, const struct qstr *name,
			    __u32 *ino_out)
{
	struct super_block *sb = dir->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode_info *ci = SQUFS_I(dir);
	__u32 total_q = le32_to_cpu(ci->raw.extent_count) * SQUFS_Q_PER_EXT;
	u8 want_hash[32];
	struct squfs_lookup_arg arg;
	__u32 q;
	int ret;

	if (name->len > SQUFS_MAX_NAME)
		return -ENAMETOOLONG;
	if (squfs_hash(sbi->tfm, name->name, name->len, want_hash) != 0)
		return -EIO;
	arg.want_hash = want_hash;
	arg.want_name = name->name;
	arg.want_len = name->len;
	arg.ino = 0;

	for (q = 0; q < total_q; q++) {
		struct squfs_dir_quantum *dq;
		unsigned int pos = 0;

		dq = kmalloc(sizeof(*dq), GFP_NOFS);
		if (!dq)
			return -ENOMEM;
		ret = squfs_read_dir_quantum(sb, ci, q, dq);
		if (ret == 0)
			ret = squfs_walk_quantum(dq, &pos, squfs_lookup_emit,
						 &arg);
		kfree(dq);
		if (ret < 0)
			return ret;
		if (ret == 1)
			break; /* found */
	}
	if (arg.ino == 0)
		return -ENOENT;
	*ino_out = arg.ino;
	return 0;
}

/* ------------------------------------------------------------------ */
/* inode construction                                                  */
/* ------------------------------------------------------------------ */
static struct inode *squfs_iget(struct super_block *sb, __u32 ino_nr)
{
	struct inode *inode;
	struct squfs_inode_info *ci;
	struct squfs_inode raw;
	umode_t mode;
	int ret;

	if (ino_nr == 0)
		return ERR_PTR(-EIO);
	inode = iget_locked(sb, ino_nr);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!(inode->i_state & I_NEW))
		return inode; /* already instantiated and validated */

	ci = SQUFS_I(inode);
	ret = squfs_read_inode_rec(sb, ino_nr, &raw);
	if (ret != 0)
		goto fail;
	if (squfs_inode_free(&raw)) {
		ret = -EIO; /* a looked-up slot must be allocated */
		goto fail;
	}
	ci->raw = raw;

	mode = le32_to_cpu(raw.mode);
	inode->i_mode = mode;
	inode->i_uid = make_kuid(&init_user_ns, le32_to_cpu(raw.uid));
	inode->i_gid = make_kgid(&init_user_ns, le32_to_cpu(raw.gid));
	set_nlink(inode, le32_to_cpu(raw.nlink));
	i_size_write(inode, le64_to_cpu(raw.size));
	inode->i_blocks = (__u64)le32_to_cpu(raw.extent_count) *
		(SQUFS_EXT_BYTES / 512);
	inode_set_atime_to_ts(inode,
		(struct timespec64){ .tv_sec = (time64_t)le64_to_cpu(raw.atime) });
	inode_set_mtime_to_ts(inode,
		(struct timespec64){ .tv_sec = (time64_t)le64_to_cpu(raw.mtime) });
	inode_set_ctime_to_ts(inode,
		(struct timespec64){ .tv_sec = (time64_t)le64_to_cpu(raw.ctime) });

	if (S_ISDIR(mode)) {
		inode->i_op = &squfs_dir_inode_operations;
		inode->i_fop = &squfs_dir_operations;
	} else if (S_ISREG(mode)) {
		inode->i_op = &squfs_file_inode_operations;
		inode->i_fop = &squfs_file_operations;
		inode->i_mapping->a_ops = &squfs_address_operations;
	} else {
		ret = -EIO; /* rev1 stores only regular files and directories */
		goto fail;
	}
	unlock_new_inode(inode);
	return inode;

fail:
	iget_failed(inode);
	return ERR_PTR(ret);
}

/* ------------------------------------------------------------------ */
/* Directory inode operations                                          */
/* ------------------------------------------------------------------ */
static struct dentry *squfs_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags)
{
	struct inode *inode;
	__u32 ino_nr = 0;
	int ret;

	if (flags & LOOKUP_RCU)
		return ERR_PTR(-ECHILD);
	ret = squfs_dir_lookup(dir, &dentry->d_name, &ino_nr);
	if (ret == -ENOENT)
		return NULL; /* cached negative dentry */
	if (ret != 0)
		return ERR_PTR(ret);
	inode = squfs_iget(dir->i_sb, ino_nr);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	return d_splice_alias(inode, dentry);
}

static int squfs_getattr(struct mnt_idmap *mnt_idmap,
			 const struct path *path, struct kstat *stat,
			 u32 request_mask, unsigned int query_flags)
{
	generic_fillattr(mnt_idmap, request_mask,
			 d_inode(path->dentry), stat);
	return 0;
}

static const struct inode_operations squfs_dir_inode_operations = {
	.lookup = squfs_lookup,
	.getattr = squfs_getattr,
};

static const struct inode_operations squfs_file_inode_operations = {
	.getattr = squfs_getattr,
};

/* ------------------------------------------------------------------ */
/* readdir: ctx->pos = 2 (after virtual "." "..") + q*8064 + byte off. */
/* ------------------------------------------------------------------ */
static int squfs_readdir_emit(const struct squfs_direntry_head *h,
			      const char *name, void *arg)
{
	struct dir_context *ctx = arg;
	unsigned int dtype = DT_UNKNOWN;

	if (le16_to_cpu(h->flags) & SQUFS_ENT_F_DIR)
		dtype = DT_DIR;
	else if (le16_to_cpu(h->flags) & SQUFS_ENT_F_REG)
		dtype = DT_REG;
	return !dir_emit(ctx, name, le16_to_cpu(h->name_len),
			 le32_to_cpu(h->ino), dtype);
}

static int squfs_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct squfs_inode_info *ci = SQUFS_I(dir);
	__u32 total_q = le32_to_cpu(ci->raw.extent_count) * SQUFS_Q_PER_EXT;

	if (!dir_emit_dots(file, ctx))
		return 0;

	while (ctx->pos >= 2 &&
	       (__u64)(ctx->pos - 2) / SQUFS_DIR_DATA_BYTES < total_q) {
		struct squfs_dir_quantum *dq;
		unsigned int pos;
		__u64 q = (__u64)(ctx->pos - 2) / SQUFS_DIR_DATA_BYTES;
		int ret;

		dq = kmalloc(sizeof(*dq), GFP_NOFS);
		if (!dq)
			return -ENOMEM;
		pos = (ctx->pos - 2) % SQUFS_DIR_DATA_BYTES;
		ret = squfs_read_dir_quantum(dir->i_sb, ci, q, dq);
		if (ret == 0)
			ret = squfs_walk_quantum(dq, &pos, squfs_readdir_emit,
						 ctx);
		if (ret == 1) {
			/* dir_emit ring full: resume at the current entry */
			ctx->pos = 2 + q * SQUFS_DIR_DATA_BYTES + pos;
			kfree(dq);
			return 0;
		}
		kfree(dq);
		if (ret != 0)
			return ret;
		ctx->pos = 2 + (q + 1) * SQUFS_DIR_DATA_BYTES;
	}
	ctx->pos = 2 + (__u64)total_q * SQUFS_DIR_DATA_BYTES;
	return 0;
}

static const struct file_operations squfs_dir_operations = {
	.llseek = generic_file_llseek,
	.read = generic_read_dir,
	.iterate_shared = squfs_readdir,
};

/* ------------------------------------------------------------------ */
/* File read path: page cache + buffer heads over the direct extents.  */
/* ------------------------------------------------------------------ */
static int squfs_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	struct super_block *sb = inode->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode_info *ci = SQUFS_I(inode);
	__u64 pos = (__u64)folio->index << PAGE_SHIFT;
	__u64 size = i_size_read(inode);
	void *kaddr;
	int ret = 0;

	kaddr = kmap_local_page(&folio->page);
	if (pos >= size) {
		memset(kaddr, 0, PAGE_SIZE); /* reads past EOF: zeros */
		goto out;
	}

	if (pos / SQUFS_EXT_BYTES >= le32_to_cpu(ci->raw.extent_count)) {
		ret = -EIO; /* size claims data the extent list does not cover */
		goto out;
	}
	{
		unsigned int off_in_ext = pos % SQUFS_EXT_BYTES;
		__u32 ext = le32_to_cpu(ci->raw.extents[pos / SQUFS_EXT_BYTES]);
		__u64 voff;

		if (ext == SQUFS_EXT_NONE) {
			/* unwritten region inside a truncated file: zeros */
			memset(kaddr, 0, PAGE_SIZE);
			goto tail;
		}
		if (ext >= sbi->extent_count) {
			ret = -EIO;
			goto out;
		}
		voff = sbi->data_offset + (__u64)ext * SQUFS_EXT_BYTES +
			off_in_ext;
		{
			struct buffer_head *bh;

			bh = sb_bread(sb, (sector_t)(voff >> sb->s_blocksize_bits));
			if (!bh) {
				ret = -EIO;
				goto out;
			}
			memcpy(kaddr, bh->b_data + (voff & (sb->s_blocksize - 1)),
			       PAGE_SIZE);
			brelse(bh);
		}
	}
tail:
	if (pos + PAGE_SIZE > size)
		memset(kaddr + (unsigned int)(size - pos), 0,
		       PAGE_SIZE - (unsigned int)(size - pos));
out:
	kunmap_local(kaddr);
	if (ret == 0) {
		flush_dcache_page(&folio->page);
		folio_mark_uptodate(folio);
	}
	folio_unlock(folio);
	return ret;
}

static const struct address_space_operations squfs_address_operations = {
	.read_folio = squfs_read_folio,
};

static const struct file_operations squfs_file_operations = {
	.llseek = generic_file_llseek,
	.read_iter = generic_file_read_iter,
	.mmap = generic_file_mmap,
};

/* ------------------------------------------------------------------ */
/* statfs / super operations                                           */
/* ------------------------------------------------------------------ */
static int squfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;

	buf->f_type = SQUFS_VFS_MAGIC;
	buf->f_bsize = SQUFS_EXT_BYTES;
	buf->f_frsize = SQUFS_EXT_BYTES;
	buf->f_blocks = sbi->extent_count;
	buf->f_bfree = 0;
	buf->f_bavail = 0;
	buf->f_files = sbi->inode_count;
	buf->f_ffree = sbi->inode_count - sbi->inode_used;
	buf->f_namelen = SQUFS_MAX_NAME;
	return 0;
}

static int squfs_show_options(struct seq_file *m, struct dentry *root)
{
	seq_puts(m, ",ro");
	return 0;
}

static void squfs_put_super(struct super_block *sb)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;

	if (sbi) {
		if (sbi->tfm)
			crypto_free_shash(sbi->tfm);
		kfree(sbi);
		sb->s_fs_info = NULL;
	}
}

static const struct super_operations squfs_super_operations = {
	.alloc_inode = squfs_alloc_inode,
	.destroy_inode = squfs_destroy_inode,
	.statfs = squfs_statfs,
	.put_super = squfs_put_super,
	.show_options = squfs_show_options,
};

/* ------------------------------------------------------------------ */
/* Mount: superblock pair with backup fallback (like user-space open), */
/* full inode-table validation, crypto KAT, eager root validation.     */
/* ------------------------------------------------------------------ */
static int squfs_load_sb_block(struct super_block *sb, __u64 offset,
			       struct squfs_superblock *out)
{
	struct buffer_head *bh;

	bh = sb_bread(sb, (sector_t)(offset >> sb->s_blocksize_bits));
	if (!bh)
		return SQUFS_SB_CORRUPT;
	memcpy(out, bh->b_data, sizeof(*out));
	brelse(bh);
	return 0;
}

static int squfs_validate_inode_table(struct super_block *sb)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	u8 *image;
	__u32 q, s, used = 0;
	int ret = 0;

	image = kmalloc(SQUFS_Q_BYTES, GFP_NOFS);
	if (!image)
		return -ENOMEM;
	for (q = 0; q < sbi->inode_quanta; q++) {
		__u64 off = sbi->inode_base + (__u64)q * SQUFS_Q_BYTES;

		if (squfs_read_quantum(sb, off, image) != 0) {
			ret = -EIO;
			break;
		}
		for (s = 0; s < SQUFS_INODES_PER_Q; s++) {
			struct squfs_inode rec;

			memcpy(&rec, image + s * SQUFS_INODE_BYTES, sizeof(rec));
			if (squfs_validate_inode_rec(sbi->tfm, &rec) != 0) {
				ret = -EIO;
				break;
			}
			if (!squfs_inode_free(&rec))
				used++;
		}
		if (ret != 0)
			break;
	}
	kfree(image);
	sbi->inode_used = used;
	return ret;
}

static int squfs_validate_root_dir(struct inode *root)
{
	struct squfs_sb_info *sbi = root->i_sb->s_fs_info;
	struct squfs_inode_info *ci = SQUFS_I(root);
	__u32 total_q = le32_to_cpu(ci->raw.extent_count) * SQUFS_Q_PER_EXT;
	__u32 q;

	if (!S_ISDIR(root->i_mode) || le32_to_cpu(ci->raw.extent_count) == 0 ||
	    le32_to_cpu(ci->raw.extents[0]) >= sbi->extent_count)
		return -EIO;
	for (q = 0; q < total_q; q++) {
		struct squfs_dir_quantum *dq;
		unsigned int pos = 0;
		int ret;

		dq = kmalloc(sizeof(*dq), GFP_NOFS);
		if (!dq)
			return -ENOMEM;
		ret = squfs_read_dir_quantum(root->i_sb, ci, q, dq);
		if (ret == 0)
			ret = squfs_walk_quantum(dq, &pos, NULL, NULL);
		kfree(dq);
		if (ret != 0)
			return ret;
	}
	return 0;
}

static int squfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct squfs_sb_info *sbi;
	struct squfs_superblock *disk;
	struct crypto_shash *tfm;
	struct inode *root;
	__u64 file_bytes;
	u8 kat[32];
	int status;
	int ret;

	sbi = kzalloc(sizeof(*sbi), GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;
	sb->s_fs_info = sbi;

	if (!sb_set_blocksize(sb, 4096)) {
		kfree(sbi);
		sb->s_fs_info = NULL;
		return -EINVAL;
	}

	tfm = crypto_alloc_shash("streebog256", 0, 0);
	if (IS_ERR(tfm)) {
		pr_err("squfs_ro: streebog256 crypto unavailable (streebog_generic loaded?)\n");
		kfree(sbi);
		sb->s_fs_info = NULL;
		return -EIO;
	}
	sbi->tfm = tfm;

	/* Known-answer test on the RAW kernel output: it must equal the canonical
	 * RFC 6986 digest of the empty message. On-disk comparisons go through
	 * squfs_hash (reversed to the squfs::streebog256 representation).
	 */
	if (squfs_hash_raw(tfm, squfs_streebog256_empty, 0, kat) != 0 ||
	    memcmp(kat, squfs_streebog256_empty, 32) != 0) {
		pr_err("squfs_ro: streebog256 KAT mismatch (need RFC 6986 byte order)\n");
		crypto_free_shash(tfm);
		kfree(sbi);
		sb->s_fs_info = NULL;
		return -EIO;
	}

	disk = kmalloc(sizeof(*disk), GFP_NOFS);
	if (!disk) {
		crypto_free_shash(tfm);
		kfree(sbi);
		sb->s_fs_info = NULL;
		return -ENOMEM;
	}

	file_bytes = bdev_nr_bytes(sb->s_bdev);
	status = squfs_load_sb_block(sb, SQUFS_SB_PRIM_OFF, disk);
	if (status == 0)
		status = squfs_validate_sb(disk, tfm, file_bytes);
	if (status == SQUFS_SB_OK) {
		sbi->used_backup = 0;
	} else {
		int bak_status = squfs_load_sb_block(sb, SQUFS_SB_BAK_OFF, disk);

		if (bak_status == 0)
			bak_status = squfs_validate_sb(disk, tfm, file_bytes);
		if (bak_status != SQUFS_SB_OK) {
			pr_err("squfs_ro: no valid superblock (primary=%d backup=%d)\n",
			       status, bak_status);
			kfree(disk);
			crypto_free_shash(tfm);
			kfree(sbi);
			sb->s_fs_info = NULL;
			return (status == SQUFS_SB_BAD_GEOMETRY ||
				bak_status == SQUFS_SB_BAD_GEOMETRY) ?
				-EINVAL : -EIO;
		}
		sbi->used_backup = 1;
	}
	memcpy(sbi->uuid, disk->uuid, 16);

	sbi->data_offset = le64_to_cpu(disk->data_offset);
	sbi->extent_count = le64_to_cpu(disk->extent_count);
	sbi->inode_count = le32_to_cpu(disk->meta.inode_count);
	sbi->inode_quanta = le32_to_cpu(disk->meta.inode_quanta);
	sbi->inode_base = SQUFS_META_OFF +
		(__u64)le32_to_cpu(disk->meta.bitmap_quanta) * SQUFS_Q_BYTES;
	strscpy(sbi->label, disk->label, sizeof(sbi->label));
	kfree(disk);

	sb->s_magic = SQUFS_VFS_MAGIC;
	sb->s_maxbytes = SQUFS_MAX_FILE_BYTES;
	sb->s_time_gran = 1;
	sb->s_op = &squfs_super_operations;
	sb->s_flags |= SB_RDONLY;

	ret = squfs_validate_inode_table(sb);
	if (ret != 0) {
		pr_err("squfs_ro: inode table validation failed (%d)\n", ret);
		return ret;
	}

	root = squfs_iget(sb, SQUFS_ROOT_INO);
	if (IS_ERR(root)) {
		ret = PTR_ERR(root);
		pr_err("squfs_ro: root inode unavailable (%d)\n", ret);
		return ret;
	}
	ret = squfs_validate_root_dir(root);
	if (ret != 0) {
		iput(root);
		pr_err("squfs_ro: root directory quanta invalid (%d)\n", ret);
		return ret;
	}
	sb->s_root = d_make_root(root);
	if (!sb->s_root)
		return -ENOMEM;

	pr_info("squfs_ro: mounted label=\"%s\" %llu extents, %u inodes (%u used), %s superblock\n",
		sbi->label, sbi->extent_count, sbi->inode_count,
		sbi->inode_used, sbi->used_backup ? "backup" : "primary");
	return 0;
}

static int squfs_fc_get_tree(struct fs_context *fc)
{
	return get_tree_bdev(fc, squfs_fill_super);
}

static const struct fs_context_operations squfs_context_ops = {
	.parse_param = vfs_parse_fs_param_source,
	.get_tree = squfs_fc_get_tree,
};

static int squfs_init_fs_context(struct fs_context *fc)
{
	fc->ops = &squfs_context_ops;
	return 0;
}

static struct file_system_type squfs_fs_type = {
	.owner = THIS_MODULE,
	.name = "squfs_ro",
	.init_fs_context = squfs_init_fs_context,
	.kill_sb = kill_block_super,
	.fs_flags = FS_REQUIRES_DEV,
};

/* ------------------------------------------------------------------ */
/* Inode slab                                                          */
/* ------------------------------------------------------------------ */
static struct inode *squfs_alloc_inode(struct super_block *sb)
{
	struct squfs_inode_info *ci;

	ci = kmem_cache_alloc(squfs_inode_cachep, GFP_KERNEL);
	if (!ci)
		return NULL;
	return &ci->vfs_inode;
}

static void squfs_destroy_inode(struct inode *inode)
{
	kmem_cache_free(squfs_inode_cachep, SQUFS_I(inode));
}

static void squfs_inode_init_once(void *ptr)
{
	inode_init_once(ptr);
}

/* ------------------------------------------------------------------ */
/* Module init/exit                                                    */
/* ------------------------------------------------------------------ */
static int __init squfs_init(void)
{
	int ret;

	squfs_crc32c_init();
	squfs_inode_cachep = kmem_cache_create("squfs_inode_info",
					       sizeof(struct squfs_inode_info),
					       0, SLAB_RECLAIM_ACCOUNT,
					       squfs_inode_init_once);
	if (!squfs_inode_cachep)
		return -ENOMEM;
	ret = register_filesystem(&squfs_fs_type);
	if (ret != 0) {
		kmem_cache_destroy(squfs_inode_cachep);
		return ret;
	}
	pr_info("squfs_ro: SQUFS01-rev1 read-only VFS registered\n");
	return 0;
}

static void __exit squfs_exit(void)
{
	unregister_filesystem(&squfs_fs_type);
	kmem_cache_destroy(squfs_inode_cachep);
	pr_info("squfs_ro: unregistered\n");
}

module_init(squfs_init);
module_exit(squfs_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("QNEX SQUFS program");
MODULE_ALIAS_FS("squfs_ro");
MODULE_DESCRIPTION("Read-only VFS for SQUFS01 metadata-revision-1 volumes (8K quantum / 64K extent)");
