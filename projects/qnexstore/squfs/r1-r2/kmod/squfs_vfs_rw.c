// SPDX-License-Identifier: GPL-3.0
/*
 * squfs_vfs_rw: read-write kernel VFS for SQUFS01 metadata revision 1
 * volumes (autonomous RW wave after integration round 3, on top of the
 * squfs_ro ЭТАП 1.Б module).
 *
 * On-disk contract (docs/SQUFS01-FORMAT.ru.md §1-10, ADR-109):
 *   superblock (primary @0, backup @64K; SECDED + CRC32C + Streebog-256
 *   over [0..160)), WAL area (7 slots x (1 header + 8 payload quanta);
 *   commit protocol PREPARED -> COMMITTED -> APPLIED with a flush after
 *   every state change, ADR-103), QNXBM01 free-extent bitmap, fixed inode
 *   table (256-byte records), QNXDIR01 directories (8K quanta, packed
 *   entries), file data in direct 64K extents (max 8 per inode = 512 KiB).
 *
 * Semantics mirror the user-space reference (src/squfs_fs.cpp namespace
 * operations, src/squfs_wal.cpp commit/replay protocol, src/squfs_dir.cpp
 * directory packing): every mutation is staged in in-memory metadata and
 * persisted as WAL transactions before the syscall returns; file data
 * writes go through WAL_TYPE_DATA extent transactions driven by writeback,
 * so a crash at any point leaves the volume either committed (replayed
 * idempotently on the next mount) or untouched (PREPARED-only txns are
 * ignored). fsync(2) therefore means: write back dirty pages (each page is
 * a complete WAL DATA transaction) and flush the block device.
 *
 * Superblock fallback: a mount that validates the backup superblock (primary
 * unavailable) comes up DEGRADED READ-ONLY - WAL replay is skipped (the
 * journal is not trusted with a broken primary SB) and every mutating path
 * refuses with -EROFS.
 *
 * Streebog-256 comes from the kernel crypto API ("streebog256", module
 * streebog_generic); the kernel emits the canonical RFC 6986 byte order and
 * squfs_rw reverses it into the on-disk squfs::streebog256 representation,
 * exactly like squfs_ro (ADR-115). SECDED-32 is the Hamming(39,32) profile
 * ported bit-for-bit from squfs::secded_encode/secded_block_fold
 * (src/squfs_crypto.cpp) - used both to seal freshly written WAL headers and
 * to validate/repair headers during replay, byte-identical with the
 * user-space engine.
 *
 * Disposable-VM scope: registers a block-device filesystem type "squfs_rw".
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/seq_file.h>
#include <linux/blkdev.h>
#include <linux/buffer_head.h>
#include <linux/pagemap.h>
#include <linux/highmem.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/statfs.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/ratelimit.h>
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
#define SQUFS_WAL_TXN_QUANTA (1u + SQUFS_Q_PER_EXT)
#define SQUFS_WAL_MAX_TXN    (SQUFS_WAL_QUANTA / SQUFS_WAL_TXN_QUANTA)
#define SQUFS_META_OFF       655360ull
#define SQUFS_MIN_TOTAL      (SQUFS_META_OFF + 8ull * SQUFS_EXT_BYTES)
#define SQUFS_MAX_EXTENTS    8u
#define SQUFS_INODE_BYTES    256u
#define SQUFS_INODES_PER_Q   (SQUFS_Q_BYTES / SQUFS_INODE_BYTES)
#define SQUFS_MAX_NAME       255u
#define SQUFS_BM_HEADER      128u
#define SQUFS_BM_BITS_BYTES  (SQUFS_Q_BYTES - SQUFS_BM_HEADER)
#define SQUFS_BM_CAPACITY    (SQUFS_BM_BITS_BYTES * 8u)
#define SQUFS_DIR_HDR_BYTES  128u
#define SQUFS_DIR_DATA_BYTES (SQUFS_Q_BYTES - SQUFS_DIR_HDR_BYTES)
#define SQUFS_MAX_FILE_BYTES (SQUFS_MAX_EXTENTS * SQUFS_EXT_BYTES)
#define SQUFS_VFS_MAGIC      0x53465153u /* "SQFS": f_type for statfs */
#define SQUFS_ROOT_INO       1u
#define SQUFS_EXT_NONE       0xffffffffu
#define SQUFS_ENT_F_REG      1u
#define SQUFS_ENT_F_DIR      2u

#define WAL_ST_PREPARED      1u
#define WAL_ST_COMMITTED     2u
#define WAL_ST_APPLIED       3u
#define WAL_TYPE_DATA        0u
#define WAL_TYPE_META        1u
#define WAL_TYPE_SNAPSHOT    2u

#define SQUFS_SB_SECDED_WORDS  36u   /* (20 + 124) / 4 */
#define SQUFS_WAL_SECDED_WORDS 97u   /* (36 + 352) / 4 */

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

struct squfs_wal_quantum_desc {
	__le32 crc32c;
	__u8   streebog[32];
	__le32 offset_in_extent;
};

/* The on-disk format deliberately places a u32 `type` at offset 394 (not
 * naturally aligned): the struct must be packed so the member offsets and
 * the overall size match WalTxnHeaderV1 (squfs01.h) byte-for-byte.
 */
struct squfs_wal_header {
	__u8   magic[8];
	__le32 version;
	__le32 state;
	__le64 seq;
	__le64 extent_offset;
	__le32 valid_mask;
	__le32 header_crc32c;
	struct squfs_wal_quantum_desc quanta[SQUFS_Q_PER_EXT];
	__u8   extent_streebog[32];
	__u8   secded;          /* offset 392 */
	__u8   reserved_pad0;   /* 393 */
	__le32 type;            /* 394 */
	__u8   reserved_pad1[2];/* 398 */
	__u8   secded_words[SQUFS_WAL_SECDED_WORDS]; /* offset 400 */
	__u8   reserved[SQUFS_Q_BYTES - 400 - SQUFS_WAL_SECDED_WORDS];
} __attribute__((packed));

static_assert(sizeof(struct squfs_wal_header) == SQUFS_Q_BYTES,
	      "squfs_wal_header must be exactly one quantum");
static_assert(offsetof(struct squfs_wal_header, type) == 394,
	      "wal type field at offset 394");
static_assert(offsetof(struct squfs_wal_header, secded_words) == 400,
	      "wal secded_words at offset 400");

/* One target quantum image of a WAL_TYPE_META transaction. */
struct squfs_meta_target {
	__u64 offset; /* absolute, quantum-aligned */
	const u8 *image;
};

/* One cached directory: quanta images are the on-disk bytes, resealed in
 * place on mutation; "unwritten" tracks lazy-format quanta (all-zero on
 * disk, decode as empty), "dirty" marks quanta pending a WAL commit. */
struct squfs_dirc {
	struct list_head list;
	__u32 ino;
	__u32 extent_count;
	__u32 extents[SQUFS_MAX_EXTENTS];
	__u32 nquanta;                 /* extent_count * SQUFS_Q_PER_EXT */
	__u8  *img;                    /* nquanta * SQUFS_Q_BYTES */
	__u8  *dirty;                  /* nquanta flags */
	__u8  *unwritten;              /* nquanta flags */
};

struct squfs_sb_info {
	struct crypto_shash *tfm;
	__u64 data_offset;
	__u64 extent_count;
	__u64 inode_base;      /* absolute offset of the inode table */
	__u64 bitmap_base;     /* absolute offset of the bitmap area */
	__u32 inode_count;
	__u32 inode_quanta;
	__u32 bitmap_quanta;
	__u32 inode_used;
	__u64 bm_used;
	__u8  *bm_bits;        /* bitmap_quanta * SQUFS_BM_BITS_BYTES */
	__u8  *bm_dirty;       /* bitmap_quanta flags */
	struct squfs_inode *itable; /* inode_quanta * SQUFS_INODES_PER_Q */
	__u8  *itab_dirty;     /* inode_quanta flags */
	struct list_head dirs; /* cached directories */
	struct mutex meta_lock;
	__u64 wal_next_seq;
	__u32 wal_cursor;
	bool  wal_scanned;
	__u32 used_backup;
	__u32 degraded;        /* backup superblock: read-only mount */
	__u8  uuid[16];
	char  label[33];
};

struct squfs_inode_info {
	struct inode vfs_inode;
	struct squfs_inode raw; /* validated in-memory copy */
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
static int squfs_fsync(struct file *file, loff_t start, loff_t end,
		       int datasync);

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

/* ------------------------------------------------------------------ */
/* SECDED-32: Hamming(39,32) per 32-bit little-endian word —           */
/* bit-for-bit port of squfs::secded_encode/secded_decode/             */
/* secded_block_fold (src/squfs_crypto.cpp). Single-bit errors are     */
/* corrected, double-bit detected (never mis-fixed), syndromes outside */
/* the 39-bit codeword mean >=3 flipped bits in one word (uncorrectable)*/
/* ------------------------------------------------------------------ */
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

/* map 1-based codeword position -> data bit index, skipping 1,2,4,8,16,32 */
static int squfs_secded_data_index(int pos)
{
	static const int pw[6] = { 1, 2, 4, 8, 16, 32 };
	int idx = pos - 1;
	int k;

	for (k = 0; k < 6; k++)
		if (pw[k] < pos)
			--idx;
	return idx;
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

enum squfs_secded_status {
	SQUFS_SECDED_OK = 0,
	SQUFS_SECDED_CORRECTED,
	SQUFS_SECDED_DOUBLE,
	SQUFS_SECDED_UNCORRECTABLE,
};

static enum squfs_secded_status squfs_secded_decode_word(u32 *data, u8 code)
{
	const u8 check6 = code & 0x3f;
	u8 syn = 0;
	int tot;
	int i, j;

	for (j = 0; j < 6; j++) {
		int par = (check6 >> j) & 1;

		for (i = 0; i < 32; i++)
			if (squfs_secded_data_position(i) & (1 << j))
				par ^= (*data >> i) & 1;
		syn |= (u8)(par << j);
	}
	syn &= 0x3f;

	tot = squfs_parity32(*data) ^ ((code >> 6) & 1);
	for (j = 0; j < 6; j++)
		tot ^= (check6 >> j) & 1;

	if (!syn && !tot)
		return SQUFS_SECDED_OK;
	if (!syn)
		return SQUFS_SECDED_CORRECTED; /* overall parity bit flipped */
	if (tot) {
		const int pos = syn;

		if (pos > 38)
			return SQUFS_SECDED_UNCORRECTABLE;
		if ((pos & (pos - 1)) == 0)
			return SQUFS_SECDED_CORRECTED; /* a check bit flipped */
		*data ^= 1u << squfs_secded_data_index(pos);
		return SQUFS_SECDED_CORRECTED;
	}
	return SQUFS_SECDED_DOUBLE;
}

static void squfs_secded_block_encode(const u8 *data, size_t len,
				      u8 *codes_out)
{
	size_t w;

	for (w = 0; w < len / 4; w++) {
		u32 v;

		memcpy(&v, data + 4 * w, 4);
		codes_out[w] = squfs_secded_encode_word(v);
	}
}

static u8 squfs_secded_block_fold(const u8 *codes, size_t n)
{
	u8 fold = 0;
	size_t i;

	for (i = 0; i < n; i++)
		fold ^= codes[i];
	return fold;
}

/* Correct single-bit errors in place; worst word wins. */
static enum squfs_secded_status squfs_secded_block_decode(u8 *data, size_t len,
							  const u8 *codes)
{
	enum squfs_secded_status worst = SQUFS_SECDED_OK;
	size_t w;

	for (w = 0; w < len / 4; w++) {
		u32 v;
		enum squfs_secded_status st;

		memcpy(&v, data + 4 * w, 4);
		st = squfs_secded_decode_word(&v, codes[w]);
		if (st == SQUFS_SECDED_CORRECTED) {
			memcpy(data + 4 * w, &v, 4);
			if (worst == SQUFS_SECDED_OK)
				worst = SQUFS_SECDED_CORRECTED;
		} else if (st == SQUFS_SECDED_DOUBLE) {
			if (worst != SQUFS_SECDED_UNCORRECTABLE)
				worst = SQUFS_SECDED_DOUBLE;
		} else if (st == SQUFS_SECDED_UNCORRECTABLE) {
			worst = SQUFS_SECDED_UNCORRECTABLE;
		}
	}
	return worst;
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
 * On-disk structures are sealed with squfs::streebog256, the byte reversal
 * of the kernel's canonical digest (ADR-115). Reverse before comparing or
 * storing on-disk bytes.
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

/* Streebog-256 over a quantum with its checksum field zeroed (streaming). */
static int squfs_hash_quantum(struct crypto_shash *tfm, const u8 *buf,
			      unsigned int hash_off, u8 out[32])
{
	static const u8 zero[32] = { 0 };
	u8 raw[32];
	SHASH_DESC_ON_STACK(desc, tfm);
	int ret;
	int i;

	desc->tfm = tfm;
	ret = crypto_shash_init(desc);
	if (ret == 0)
		ret = crypto_shash_update(desc, buf, hash_off);
	if (ret == 0)
		ret = crypto_shash_update(desc, zero, 32);
	if (ret == 0)
		ret = crypto_shash_update(desc, buf + hash_off + 32,
					  SQUFS_Q_BYTES - hash_off - 32);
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

/* Write one quantum through the buffer cache and push it to the device
 * before returning (the WAL protocol flushes at every state boundary). */
static int squfs_write_quantum(struct super_block *sb, __u64 offset,
			       const u8 data[SQUFS_Q_BYTES])
{
	const unsigned int bbits = sb->s_blocksize_bits;
	const unsigned int bsize = sb->s_blocksize;
	unsigned int copied = 0;

	while (copied < SQUFS_Q_BYTES) {
		struct buffer_head *bh;
		sector_t block = (sector_t)((offset + copied) >> bbits);
		unsigned int within = (offset + copied) & (bsize - 1);
		unsigned int chunk = min(bsize - within, SQUFS_Q_BYTES - copied);

		bh = sb_getblk(sb, block);
		if (!bh)
			return -EIO;
		lock_buffer(bh);
		memcpy(bh->b_data + within, data + copied, chunk);
		set_buffer_uptodate(bh);
		mark_buffer_dirty(bh);
		unlock_buffer(bh);
		sync_dirty_buffer(bh);
		if (buffer_req(bh) && !buffer_uptodate(bh)) {
			brelse(bh);
			return -EIO;
		}
		brelse(bh);
		copied += chunk;
	}
	return 0;
}

/*
 * Durability boundary for one WAL phase. The user-space engine fdatasyncs
 * the image file, which issues a device FLUSH; the kernel analog is
 * blkdev_issue_flush (a plain sync_blockdev would stop at the page cache of
 * a stacked/loop backing device and lose the write on a host power cut).
 */
static int squfs_dev_flush(struct super_block *sb)
{
	return blkdev_issue_flush(sb->s_bdev);
}

/* Generic byte-range read/write over the buffer cache (any alignment). */
static int squfs_read_range(struct super_block *sb, __u64 offset,
			    u8 *out, size_t len)
{
	const unsigned int bbits = sb->s_blocksize_bits;
	const unsigned int bsize = sb->s_blocksize;
	size_t copied = 0;

	while (copied < len) {
		struct buffer_head *bh;
		__u64 pos = offset + copied;
		unsigned int within = pos & (bsize - 1);
		unsigned int chunk = min_t(unsigned int, bsize - within, len - copied);

		bh = sb_bread(sb, (sector_t)(pos >> bbits));
		if (!bh)
			return -EIO;
		memcpy(out + copied, bh->b_data + within, chunk);
		brelse(bh);
		copied += chunk;
	}
	return 0;
}

static int squfs_write_range(struct super_block *sb, __u64 offset,
			     const u8 *data, size_t len)
{
	const unsigned int bbits = sb->s_blocksize_bits;
	const unsigned int bsize = sb->s_blocksize;
	size_t copied = 0;

	while (copied < len) {
		struct buffer_head *bh;
		__u64 pos = offset + copied;
		unsigned int within = pos & (bsize - 1);
		unsigned int chunk = min_t(unsigned int, bsize - within, len - copied);

		bh = sb_getblk(sb, (sector_t)(pos >> bbits));
		if (!bh)
			return -EIO;
		lock_buffer(bh);
		memcpy(bh->b_data + within, data + copied, chunk);
		set_buffer_uptodate(bh);
		mark_buffer_dirty(bh);
		unlock_buffer(bh);
		sync_dirty_buffer(bh);
		if (buffer_req(bh) && !buffer_uptodate(bh)) {
			brelse(bh);
			return -EIO;
		}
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

	/* Checksums over [0..160): SECDED fold + CRC32C + Streebog-256. */
	memcpy(buf, sb, sizeof(buf));
	memset(buf + 20, 0, 4);   /* header_crc32c */
	buf[148] = 0;             /* secded */
	memset(buf + 160, 0, 32); /* streebog256 */

	memcpy(body, buf, 20);
	memcpy(body + 20, buf + 24, 124);
	{
		u8 codes[SQUFS_SB_SECDED_WORDS];

		squfs_secded_block_encode(body, sizeof(body), codes);
		secded = squfs_secded_block_fold(codes, SQUFS_SB_SECDED_WORDS);
	}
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
/* In-memory metadata: bitmap, inode table, directory cache.           */
/* ------------------------------------------------------------------ */
static bool squfs_bm_test(struct squfs_sb_info *sbi, __u64 ext)
{
	if (ext >= sbi->extent_count)
		return false;
	return (sbi->bm_bits[ext >> 3] >> (ext & 7)) & 1;
}

static void squfs_bm_set(struct squfs_sb_info *sbi, __u64 ext)
{
	sbi->bm_bits[ext >> 3] |= (u8)(1u << (ext & 7));
	sbi->bm_dirty[ext / SQUFS_BM_CAPACITY] = 1;
	sbi->bm_used++;
}

static void squfs_bm_clear(struct squfs_sb_info *sbi, __u64 ext)
{
	if (!squfs_bm_test(sbi, ext))
		return;
	sbi->bm_bits[ext >> 3] &= (u8)~(1u << (ext & 7));
	sbi->bm_dirty[ext / SQUFS_BM_CAPACITY] = 1;
	sbi->bm_used--;
}

/* First-fit allocation; caller pre-checked bm_used < extent_count so this
 * cannot fail mid-mutation (the rev1 op invariant: no failure points after
 * mutations begin — squfs::Fs). */
static int squfs_bm_alloc(struct squfs_sb_info *sbi, __u32 *ext_out)
{
	__u64 e;

	for (e = 0; e < sbi->extent_count; e++) {
		if (!squfs_bm_test(sbi, e)) {
			squfs_bm_set(sbi, e);
			*ext_out = (__u32)e;
			return 0;
		}
	}
	return -ENOSPC;
}

static struct squfs_inode *squfs_itab_get(struct squfs_sb_info *sbi, __u32 ino)
{
	if (ino == 0 || ino >= sbi->inode_count)
		return NULL;
	return &sbi->itable[ino];
}

static bool squfs_inode_free(const struct squfs_inode *ino)
{
	static const u8 zero[SQUFS_INODE_BYTES];

	return memcmp(ino, zero, sizeof(*ino)) == 0;
}

static void squfs_itab_mark_dirty(struct squfs_sb_info *sbi, __u32 ino)
{
	sbi->itab_dirty[ino / SQUFS_INODES_PER_Q] = 1;
}

static void squfs_itab_release(struct squfs_sb_info *sbi, __u32 ino)
{
	struct squfs_inode *rec = squfs_itab_get(sbi, ino);

	if (!rec)
		return;
	if (rec->state)
		sbi->inode_used--;
	memset(rec, 0, sizeof(*rec));
	squfs_itab_mark_dirty(sbi, ino);
}

static int squfs_itab_alloc(struct squfs_sb_info *sbi, __u32 *ino_out)
{
	__u32 i;

	if (sbi->inode_used >= sbi->inode_count - 1)
		return -ENOSPC;
	for (i = 1; i < sbi->inode_count; i++) {
		if (sbi->itable[i].state == 0) {
			memset(&sbi->itable[i], 0, sizeof(sbi->itable[i]));
			sbi->itable[i].state = cpu_to_le32(1);
			sbi->inode_used++;
			squfs_itab_mark_dirty(sbi, i);
			*ino_out = i;
			return 0;
		}
	}
	return -ENOSPC;
}

/* Seal helpers: Streebog-256 over the structure with its checksum field
 * zeroed, stored in the on-disk (byte-reversed) representation. */
static int squfs_seal_inode(struct crypto_shash *tfm, struct squfs_inode *ino)
{
	struct squfs_inode tmp = *ino;
	u8 h[32];

	memset(tmp.streebog256, 0, 32);
	if (squfs_hash(tfm, &tmp, sizeof(tmp), h) != 0)
		return -EIO;
	memcpy(ino->streebog256, h, 32);
	return 0;
}

static int squfs_validate_inode_rec(struct crypto_shash *tfm,
				    const struct squfs_inode *ino)
{
	struct squfs_inode tmp;
	u8 h[32];

	if (squfs_inode_free(ino))
		return 0;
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

static int squfs_export_bitmap_quantum(struct squfs_sb_info *sbi, __u32 qidx,
				       u8 out[SQUFS_Q_BYTES])
{
	const unsigned int hash_off = 32; /* streebog256 field of QNXBM01 */
	__u64 base = (__u64)qidx * SQUFS_BM_CAPACITY;
	__u32 used = 0;
	__u64 e;
	u8 h[32];

	memset(out, 0, SQUFS_Q_BYTES);
	memcpy(out, "QNXBM01", 8);
	*(__le32 *)(out + 8) = cpu_to_le32(1);            /* version */
	*(__le32 *)(out + 12) = cpu_to_le32(qidx);        /* quantum_index */
	*(__u64 *)(out + 16) = cpu_to_le64(base);         /* base_extent */
	*(__le32 *)(out + 24) = cpu_to_le32(SQUFS_BM_CAPACITY); /* capacity_bits */
	for (e = base; e < base + SQUFS_BM_CAPACITY && e < sbi->extent_count; e++)
		if (squfs_bm_test(sbi, e))
			used++;
	*(__le32 *)(out + 28) = cpu_to_le32(used);        /* used_bits */
	memcpy(out + SQUFS_BM_HEADER,
	       sbi->bm_bits + (__u64)qidx * SQUFS_BM_BITS_BYTES,
	       SQUFS_BM_BITS_BYTES);
	if (squfs_hash_quantum(sbi->tfm, out, hash_off, h) != 0)
		return -EIO;
	memcpy(out + hash_off, h, 32);
	return 0;
}

static int squfs_export_inode_quantum(struct squfs_sb_info *sbi, __u32 qidx,
				      u8 out[SQUFS_Q_BYTES])
{
	__u32 s;

	for (s = 0; s < SQUFS_INODES_PER_Q; s++) {
		struct squfs_inode *rec = (struct squfs_inode *)
			(out + s * SQUFS_INODE_BYTES);

		*rec = sbi->itable[(__u64)qidx * SQUFS_INODES_PER_Q + s];
		if (rec->state)
			if (squfs_seal_inode(sbi->tfm, rec) != 0)
				return -EIO;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* WAL engine (mirrors src/squfs_wal.cpp).                             */
/*                                                                     */
/* Commit protocol (ADR-103): zero the old header, write the 8 payload */
/* quanta, write the PREPARED header, flush; publish COMMITTED, flush  */
/* (ACK point); apply to the target, flush; publish APPLIED, flush.    */
/* Every phase is driven to completion synchronously, so once a system */
/* call returns the transaction is fully applied; a crash mid-transact-*/
/* ion is resolved by idempotent replay of the COMMITTED prefix.       */
/* ------------------------------------------------------------------ */
static __u64 squfs_wal_slot_off(__u32 slot)
{
	return SQUFS_WAL_OFF + (__u64)slot * SQUFS_WAL_TXN_QUANTA * SQUFS_Q_BYTES;
}

/* SECDED body of a WAL header: [0..36) + [40..392). */
static void squfs_wal_secded_body(const struct squfs_wal_header *h, u8 *body)
{
	const u8 *raw = (const u8 *)h;

	memcpy(body, raw, 36);
	memcpy(body + 36, raw + 40, 352);
}

static void squfs_wal_seal(struct squfs_wal_header *h)
{
	u8 body[36 + 352];
	u8 buf[400];

	h->header_crc32c = 0;
	h->secded = 0;
	squfs_wal_secded_body(h, body);
	squfs_secded_block_encode(body, sizeof(body), h->secded_words);
	h->secded = squfs_secded_block_fold(h->secded_words,
					    SQUFS_WAL_SECDED_WORDS);
	memcpy(buf, h, sizeof(buf));
	memset(buf + 36, 0, 4);
	buf[392] = 0;
	h->header_crc32c = cpu_to_le32(squfs_crc32c(buf, 36) ^
				       squfs_crc32c(buf + 40, 400 - 40));
}

/* Validate one WAL header, repairing single-bit errors in place exactly
 * like squfs::validate_wal_header (SECDED first, then magic/version/
 * state/type/geometry, then CRC). Returns true when the header is usable. */
static bool squfs_wal_validate(struct squfs_sb_info *sbi,
			       struct squfs_wal_header *h, bool *corrected)
{
	u8 body[36 + 352];
	u8 raw_cmp[400];
	u32 crc;

	*corrected = false;
	memcpy(body, h, 36);
	memcpy(body + 36, (const u8 *)h + 40, 352);
	if (squfs_secded_block_decode(body, sizeof(body), h->secded_words) ==
	    SQUFS_SECDED_UNCORRECTABLE)
		return false;
	if (memcmp(body, h, 36) != 0 ||
	    memcmp(body + 36, (const u8 *)h + 40, 352) != 0) {
		memcpy((u8 *)h, body, 36);
		memcpy((u8 *)h + 40, body + 36, 352);
		*corrected = true;
	}
	(void)sbi;

	if (memcmp(h->magic, "SQUFSW1", 8) != 0)
		return false;
	if (le32_to_cpu(h->version) != 1)
		return false;
	if (le32_to_cpu(h->state) < WAL_ST_PREPARED ||
	    le32_to_cpu(h->state) > WAL_ST_APPLIED)
		return false;
	if (le32_to_cpu(h->type) > WAL_TYPE_SNAPSHOT)
		return false;
	if (le32_to_cpu(h->type) == WAL_TYPE_DATA) {
		if ((le64_to_cpu(h->extent_offset) % SQUFS_EXT_BYTES) != 0 ||
		    le64_to_cpu(h->extent_offset) < SQUFS_META_OFF)
			return false;
	} else {
		if (le64_to_cpu(h->extent_offset) != 0)
			return false;
	}
	if (le32_to_cpu(h->valid_mask) == 0 ||
	    (le32_to_cpu(h->valid_mask) & ~0xffu) != 0)
		return false;
	memcpy(raw_cmp, h, sizeof(raw_cmp));
	memset(raw_cmp + 36, 0, 4);
	raw_cmp[392] = 0;
	crc = squfs_crc32c(raw_cmp, 36) ^ squfs_crc32c(raw_cmp + 40, 400 - 40);
	return crc == le32_to_cpu(h->header_crc32c);
}

static bool squfs_wal_hdr_all_zero(const struct squfs_wal_header *h)
{
	const u8 *p = (const u8 *)h;
	unsigned int i;

	for (i = 0; i < sizeof(*h); i++)
		if (p[i] != 0)
			return false;
	return true;
}

/* Phases of one transaction. Callers hold sbi->meta_lock. */
static int squfs_wal_write_hdr(struct super_block *sb, __u64 off,
			       const struct squfs_wal_header *h)
{
	return squfs_write_quantum(sb, off, (const u8 *)h);
}

static int squfs_wal_start(struct super_block *sb,
			   struct squfs_wal_header *h,
			   const u8 combined[SQUFS_EXT_BYTES],
			   __u64 *hdr_off_out)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	__u64 hdr_off;
	__u32 slot;
	__u32 i;

	h->seq = cpu_to_le64(sbi->wal_next_seq++);
	slot = sbi->wal_cursor;
	hdr_off = squfs_wal_slot_off(slot);
	sbi->wal_cursor = (slot + 1) % SQUFS_WAL_MAX_TXN;
	squfs_wal_seal(h);

	{
		u8 *zero = kzalloc(SQUFS_Q_BYTES, GFP_NOFS);
		int zret;

		if (!zero)
			return -ENOMEM;
		zret = squfs_write_quantum(sb, hdr_off, zero);
		kfree(zero);
		if (zret != 0)
			return zret;
	}
	for (i = 0; i < SQUFS_Q_PER_EXT; i++)
		if (squfs_write_quantum(sb, hdr_off + (__u64)(1 + i) * SQUFS_Q_BYTES,
					combined + (__u64)i * SQUFS_Q_BYTES) != 0)
			return -EIO;
	if (squfs_wal_write_hdr(sb, hdr_off, h) != 0)
		return -EIO;
	if (squfs_dev_flush(sb) != 0)
		return -EIO;
	*hdr_off_out = hdr_off;
	return 0;
}

static int squfs_wal_commit(struct super_block *sb,
			    struct squfs_wal_header *h, __u64 hdr_off)
{
	h->state = cpu_to_le32(WAL_ST_COMMITTED);
	squfs_wal_seal(h);
	if (squfs_wal_write_hdr(sb, hdr_off, h) != 0)
		return -EIO;
	if (squfs_dev_flush(sb) != 0)
		return -EIO;
	return 0;
}

static int squfs_wal_finish(struct super_block *sb,
			    struct squfs_wal_header *h, __u64 hdr_off)
{
	h->state = cpu_to_le32(WAL_ST_APPLIED);
	squfs_wal_seal(h);
	if (squfs_wal_write_hdr(sb, hdr_off, h) != 0)
		return -EIO;
	if (squfs_dev_flush(sb) != 0)
		return -EIO;
	return 0;
}

/*
 * Journal up to 8 metadata quantum images as one WAL_TYPE_META transaction
 * and apply them to their targets (squfs::WalEngine::write_meta).
 * targets[i].offset is absolute, quantum-aligned, within [META_OFF, total).
 */
static int squfs_wal_write_meta(struct super_block *sb,
				const struct squfs_meta_target *targets,
				__u32 count)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	static const u8 zero_q[SQUFS_Q_BYTES];
	struct squfs_wal_header *hdr;
	u8 *combined;
	__u64 hdr_off;
	__u32 i, j;
	int ret = 0;

	if (count == 0 || count > SQUFS_Q_PER_EXT)
		return -EINVAL;
	combined = kvmalloc(SQUFS_EXT_BYTES, GFP_NOFS);
	hdr = kzalloc(sizeof(*hdr), GFP_NOFS);
	if (!combined || !hdr) {
		kvfree(combined);
		kfree(hdr);
		return -ENOMEM;
	}
	memcpy(hdr->magic, "SQUFSW1", 8);
	hdr->version = cpu_to_le32(1);
	hdr->state = cpu_to_le32(WAL_ST_PREPARED);
	hdr->type = cpu_to_le32(WAL_TYPE_META);
	for (i = 0; i < count; i++) {
		if ((targets[i].offset % SQUFS_Q_BYTES) != 0 ||
		    targets[i].offset < SQUFS_META_OFF ||
		    targets[i].offset + SQUFS_Q_BYTES >
		    sbi->data_offset + sbi->extent_count * SQUFS_EXT_BYTES) {
			ret = -EINVAL;
			goto out;
		}
		for (j = i + 1; j < count; j++)
			if (targets[j].offset == targets[i].offset) {
				ret = -EINVAL;
				goto out;
			}
		hdr->valid_mask = cpu_to_le32(le32_to_cpu(hdr->valid_mask) | (1u << i));
	}
	for (i = 0; i < SQUFS_Q_PER_EXT; i++) {
		const u8 *q = (i < count) ? targets[i].image : zero_q;

		hdr->quanta[i].crc32c = cpu_to_le32(squfs_crc32c(q, SQUFS_Q_BYTES));
		if (squfs_hash(sbi->tfm, q, SQUFS_Q_BYTES, hdr->quanta[i].streebog) != 0) {
			ret = -EIO;
			goto out;
		}
		hdr->quanta[i].offset_in_extent = cpu_to_le32((i < count) ?
			(__u32)(targets[i].offset / SQUFS_Q_BYTES) : 0);
		memcpy(combined + (__u64)i * SQUFS_Q_BYTES, q, SQUFS_Q_BYTES);
	}
	if (squfs_hash(sbi->tfm, combined, SQUFS_EXT_BYTES, hdr->extent_streebog) != 0) {
		ret = -EIO;
		goto out;
	}

	if (squfs_wal_start(sb, hdr, combined, &hdr_off) != 0) {
		ret = -EIO;
		goto out;
	}
	if (squfs_wal_commit(sb, hdr, hdr_off) != 0) {
		ret = -EIO;
		goto out;
	}

	for (i = 0; i < count; i++)
		if (squfs_write_quantum(sb, targets[i].offset, targets[i].image) != 0) {
			ret = -EIO;
			goto out;
		}
	if (squfs_dev_flush(sb) != 0) {
		ret = -EIO;
		goto out;
	}
	if (squfs_wal_finish(sb, hdr, hdr_off) != 0)
		ret = -EIO;
out:
	kvfree(combined);
	kfree(hdr);
	return ret;
}

/*
 * Journal one 64K data extent image (only valid_mask quanta are meaningful)
 * and merge it into the live extent (squfs::WalEngine::write_extent).
 */
static int squfs_wal_write_extent(struct super_block *sb, __u64 extent_offset,
				  const u8 extent[SQUFS_EXT_BYTES], __u32 valid_mask)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	static const u8 zero_q[SQUFS_Q_BYTES];
	struct squfs_wal_header *hdr;
	u8 *combined;
	u8 *merged;
	__u64 hdr_off;
	__u32 i;
	int ret = 0;

	if (valid_mask == 0 || (valid_mask & ~0xffu) != 0)
		return -EINVAL;
	if (extent_offset < sbi->data_offset ||
	    (extent_offset % SQUFS_EXT_BYTES) != 0 ||
	    extent_offset + SQUFS_EXT_BYTES >
	    sbi->data_offset + sbi->extent_count * SQUFS_EXT_BYTES)
		return -EINVAL;

	combined = kvmalloc(SQUFS_EXT_BYTES, GFP_NOFS);
	merged = kvmalloc(SQUFS_EXT_BYTES, GFP_NOFS);
	hdr = kzalloc(sizeof(*hdr), GFP_NOFS);
	if (!combined || !merged || !hdr) {
		ret = -ENOMEM;
		goto out;
	}
	memcpy(hdr->magic, "SQUFSW1", 8);
	hdr->version = cpu_to_le32(1);
	hdr->state = cpu_to_le32(WAL_ST_PREPARED);
	hdr->type = cpu_to_le32(WAL_TYPE_DATA);
	hdr->extent_offset = cpu_to_le64(extent_offset);
	hdr->valid_mask = cpu_to_le32(valid_mask);
	for (i = 0; i < SQUFS_Q_PER_EXT; i++) {
		const u8 *q = (valid_mask & (1u << i)) ?
			extent + (__u64)i * SQUFS_Q_BYTES : zero_q;

		hdr->quanta[i].crc32c = cpu_to_le32(squfs_crc32c(q, SQUFS_Q_BYTES));
		if (squfs_hash(sbi->tfm, q, SQUFS_Q_BYTES, hdr->quanta[i].streebog) != 0) {
			ret = -EIO;
			goto out;
		}
		hdr->quanta[i].offset_in_extent = cpu_to_le32(i * SQUFS_Q_BYTES);
		memcpy(combined + (__u64)i * SQUFS_Q_BYTES, q, SQUFS_Q_BYTES);
	}
	if (squfs_hash(sbi->tfm, combined, SQUFS_EXT_BYTES, hdr->extent_streebog) != 0) {
		ret = -EIO;
		goto out;
	}

	if (squfs_wal_start(sb, hdr, combined, &hdr_off) != 0) {
		ret = -EIO;
		goto out;
	}
	if (squfs_wal_commit(sb, hdr, hdr_off) != 0) {
		ret = -EIO;
		goto out;
	}

	if (squfs_read_range(sb, extent_offset, merged, SQUFS_EXT_BYTES) != 0) {
		ret = -EIO;
		goto out;
	}
	for (i = 0; i < SQUFS_Q_PER_EXT; i++)
		if (valid_mask & (1u << i))
			memcpy(merged + (__u64)i * SQUFS_Q_BYTES,
			       extent + (__u64)i * SQUFS_Q_BYTES, SQUFS_Q_BYTES);
	if (squfs_write_range(sb, extent_offset, merged, SQUFS_EXT_BYTES) != 0) {
		ret = -EIO;
		goto out;
	}
	if (squfs_dev_flush(sb) != 0) {
		ret = -EIO;
		goto out;
	}
	if (squfs_wal_finish(sb, hdr, hdr_off) != 0)
		ret = -EIO;
out:
	kvfree(combined);
	kvfree(merged);
	kfree(hdr);
	return ret;
}

struct squfs_wal_committed {
	struct squfs_wal_header hdr;
	__u64 hdr_off;
};

/*
 * WAL replay (squfs::WalEngine::replay): apply every valid COMMITTED
 * transaction in seq order, verifying per-quantum CRC32C + Streebog-256 and
 * the whole-payload digest; mark each transaction APPLIED afterwards.
 * PREPARED-only transactions are ignored (rolled back by definition);
 * APPLIED transactions are skipped; the scan is idempotent.
 */
static int squfs_wal_replay(struct super_block *sb)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_wal_committed *committed;
	__u32 ncommitted = 0;
	__u64 max_seq = 0;
	__u32 max_slot = 0;
	__u64 total = sbi->data_offset + sbi->extent_count * SQUFS_EXT_BYTES;
	__u32 s, i, j;
	int ret = 0;

	committed = kvmalloc(sizeof(*committed) * SQUFS_WAL_MAX_TXN, GFP_NOFS);
	if (!committed)
		return -ENOMEM;

	for (s = 0; s < SQUFS_WAL_MAX_TXN; s++) {
		struct squfs_wal_header *hdr = kzalloc(sizeof(*hdr), GFP_NOFS);
		bool corrected = false;
		__u64 hdr_off = squfs_wal_slot_off(s);

		if (!hdr) {
			ret = -ENOMEM;
			goto out;
		}
		if (squfs_read_quantum(sb, hdr_off, (u8 *)hdr) != 0) {
			kfree(hdr);
			ret = -EIO;
			goto out;
		}
		if (squfs_wal_hdr_all_zero(hdr)) {
			kfree(hdr);
			continue;
		}
		if (!squfs_wal_validate(sbi, hdr, &corrected)) {
			kfree(hdr);
			continue; /* invalid header: skip the slot */
		}
		if (corrected)
			pr_info_ratelimited("squfs_rw: secded repaired WAL header at slot %u\n", s);
		if (le64_to_cpu(hdr->seq) >= max_seq) {
			max_seq = le64_to_cpu(hdr->seq);
			max_slot = s;
		}
		if (le32_to_cpu(hdr->state) == WAL_ST_COMMITTED) {
			committed[ncommitted].hdr = *hdr;
			committed[ncommitted].hdr_off = hdr_off;
			ncommitted++;
		}
		kfree(hdr);
	}

	/* insertion sort by seq (at most 7 entries) */
	{
		struct squfs_wal_committed *tmp = kvmalloc(sizeof(*tmp), GFP_NOFS);

		if (!tmp) {
			ret = -ENOMEM;
			goto out;
		}
		for (i = 1; i < ncommitted; i++) {
			for (j = i; j > 0 &&
			     le64_to_cpu(committed[j - 1].hdr.seq) > le64_to_cpu(committed[j].hdr.seq);
			     j--) {
				*tmp = committed[j - 1];
				committed[j - 1] = committed[j];
				committed[j] = *tmp;
			}
		}
		kvfree(tmp);
	}

	for (i = 0; i < ncommitted; i++) {
		struct squfs_wal_header *hdr = &committed[i].hdr;
		u8 *combined;
		u8 *qbuf;
		u8 eh[32];

		combined = kmalloc(SQUFS_EXT_BYTES, GFP_NOFS);
		qbuf = kmalloc(SQUFS_Q_BYTES, GFP_NOFS);
		if (!combined || !qbuf) {
			kfree(qbuf);
			kfree(combined);
			ret = -ENOMEM;
			goto out;
		}
		for (j = 0; j < SQUFS_Q_PER_EXT; j++) {
			if (squfs_read_quantum(sb, committed[i].hdr_off +
					       (__u64)(1 + j) * SQUFS_Q_BYTES,
					       qbuf) != 0) {
				ret = -EIO;
				break;
			}
			if (le32_to_cpu(hdr->quanta[j].crc32c) !=
			    squfs_crc32c(qbuf, sizeof(qbuf))) {
				ret = -EIO;
				break;
			}
			if (squfs_hash(sbi->tfm, qbuf, sizeof(qbuf), eh) != 0 ||
			    memcmp(eh, hdr->quanta[j].streebog, 32) != 0) {
				ret = -EIO;
				break;
			}
			memcpy(combined + (__u64)j * SQUFS_Q_BYTES, qbuf, SQUFS_Q_BYTES);
		}
		if (ret == 0 &&
		    (squfs_hash(sbi->tfm, combined, SQUFS_EXT_BYTES, eh) != 0 ||
		     memcmp(eh, hdr->extent_streebog, 32) != 0))
			ret = -EIO;
		if (ret == 0 && le32_to_cpu(hdr->type) != WAL_TYPE_DATA) {
			/* META / SNAPSHOT: image -> absolute target quantum */
			for (j = 0; j < SQUFS_Q_PER_EXT; j++) {
				__u64 target;

				if (!(le32_to_cpu(hdr->valid_mask) & (1u << j)))
					continue;
				target = (__u64)le32_to_cpu(hdr->quanta[j].offset_in_extent) *
					 SQUFS_Q_BYTES;
				if (target < SQUFS_META_OFF || target + SQUFS_Q_BYTES > total) {
					ret = -EIO;
					break;
				}
				if (squfs_write_quantum(sb, target,
							combined + (__u64)j * SQUFS_Q_BYTES) != 0) {
					ret = -EIO;
					break;
				}
			}
		} else if (ret == 0) {
			/* DATA: merge valid quanta into the target extent */
			__u64 ext_off = le64_to_cpu(hdr->extent_offset);
			u8 *merged;

			if (ext_off + SQUFS_EXT_BYTES > total) {
				ret = -EIO;
			} else {
				merged = kmalloc(SQUFS_EXT_BYTES, GFP_NOFS);
				if (!merged) {
					ret = -ENOMEM;
				} else {
					if (squfs_read_range(sb, ext_off, merged,
							     SQUFS_EXT_BYTES) != 0) {
						ret = -EIO;
					} else {
						for (j = 0; j < SQUFS_Q_PER_EXT; j++)
							if (le32_to_cpu(hdr->valid_mask) & (1u << j))
								memcpy(merged + (__u64)j * SQUFS_Q_BYTES,
								       combined + (__u64)j * SQUFS_Q_BYTES,
								       SQUFS_Q_BYTES);
						if (squfs_write_range(sb, ext_off, merged,
								      SQUFS_EXT_BYTES) != 0)
							ret = -EIO;
					}
					kfree(merged);
				}
			}
		}
		kfree(combined);
		kfree(qbuf);
		if (ret != 0)
			goto out;
		if (squfs_dev_flush(sb) != 0) {
			ret = -EIO;
			goto out;
		}

		hdr->state = cpu_to_le32(WAL_ST_APPLIED);
		squfs_wal_seal(hdr);
		if (squfs_wal_write_hdr(sb, committed[i].hdr_off, hdr) != 0) {
			ret = -EIO;
			goto out;
		}
		if (squfs_dev_flush(sb) != 0) {
			ret = -EIO;
			goto out;
		}
	}

	sbi->wal_next_seq = max_seq + 1;
	if (sbi->wal_next_seq < 1)
		sbi->wal_next_seq = 1;
	sbi->wal_cursor = max_seq > 0 ? (max_slot + 1) % SQUFS_WAL_MAX_TXN : 0;
	sbi->wal_scanned = true;
	ret = 0;
out:
	kvfree(committed);
	return ret;
}

/*
 * Commit dirty in-memory metadata as one WAL_TYPE_META transaction
 * (squfs::Fs::commit): dirty bitmap quanta, dirty inode-table quanta and
 * dirty directory quanta, at most 8 targets per transaction (rev1 op
 * invariant). Clears the dirty flags on success.
 */
static int squfs_commit(struct super_block *sb)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_meta_target targets[SQUFS_Q_PER_EXT];
	u8 *images; /* sealed meta-region quantum images (bitmap + inode table) */
	struct squfs_dirc *dc;
	__u32 count = 0;
	__u32 q;
	__u32 n_bm = 0, n_it = 0;
	int ret = 0;

	for (q = 0; q < sbi->bitmap_quanta; q++)
		if (sbi->bm_dirty[q])
			n_bm++;
	for (q = 0; q < sbi->inode_quanta; q++)
		if (sbi->itab_dirty[q])
			n_it++;
	if (n_bm + n_it > SQUFS_Q_PER_EXT)
		return -ENOSPC; /* rev1 op invariant */
	list_for_each_entry(dc, &sbi->dirs, list) {
		__u32 lq;

		for (lq = 0; lq < dc->nquanta; lq++)
			if (dc->dirty[lq])
				count++;
	}
	count += n_bm + n_it;
	if (count == 0)
		return 0;
	if (count > SQUFS_Q_PER_EXT)
		return -ENOSPC;

	images = kvmalloc((__u64)(n_bm + n_it) * SQUFS_Q_BYTES, GFP_NOFS);
	if (!images)
		return -ENOMEM;
	count = 0;
	for (q = 0; q < sbi->bitmap_quanta; q++) {
		if (!sbi->bm_dirty[q])
			continue;
		if (squfs_export_bitmap_quantum(sbi, q,
				images + (__u64)count * SQUFS_Q_BYTES) != 0) {
			ret = -EIO;
			goto out;
		}
		targets[count].offset = sbi->bitmap_base + (__u64)q * SQUFS_Q_BYTES;
		targets[count].image = images + (__u64)count * SQUFS_Q_BYTES;
		count++;
	}
	for (q = 0; q < sbi->inode_quanta; q++) {
		if (!sbi->itab_dirty[q])
			continue;
		if (squfs_export_inode_quantum(sbi, q,
				images + (__u64)count * SQUFS_Q_BYTES) != 0) {
			ret = -EIO;
			goto out;
		}
		targets[count].offset = sbi->inode_base + (__u64)q * SQUFS_Q_BYTES;
		targets[count].image = images + (__u64)count * SQUFS_Q_BYTES;
		count++;
	}
	list_for_each_entry(dc, &sbi->dirs, list) {
		__u32 lq;

		for (lq = 0; lq < dc->nquanta; lq++) {
			__u64 off;

			if (!dc->dirty[lq])
				continue;
			if (lq / SQUFS_Q_PER_EXT >= dc->extent_count) {
				ret = -EIO;
				goto out;
			}
			off = sbi->data_offset +
				(__u64)dc->extents[lq / SQUFS_Q_PER_EXT] * SQUFS_EXT_BYTES +
				(__u64)(lq % SQUFS_Q_PER_EXT) * SQUFS_Q_BYTES;
			targets[count].offset = off;
			targets[count].image = dc->img + (__u64)lq * SQUFS_Q_BYTES;
			count++;
		}
	}
	if (squfs_wal_write_meta(sb, targets, count) != 0) {
		ret = -EIO;
		goto out;
	}

	memset(sbi->bm_dirty, 0, sbi->bitmap_quanta);
	memset(sbi->itab_dirty, 0, sbi->inode_quanta);
	list_for_each_entry(dc, &sbi->dirs, list)
		memset(dc->dirty, 0, dc->nquanta);
out:
	kvfree(images);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Directory cache (squfs::Dir over raw in-memory quantum images).     */
/* ------------------------------------------------------------------ */
static unsigned int squfs_direntry_total(unsigned int name_len)
{
	return (sizeof(struct squfs_direntry_head) + name_len + 7u) & ~7u;
}

static __u32 squfs_dir_q_used(const struct squfs_dirc *dc, __u32 lq)
{
	return le32_to_cpu(((struct squfs_dir_quantum *)
			    (dc->img + (__u64)lq * SQUFS_Q_BYTES))->used_bytes);
}

/* Validate one on-disk quantum into the cache image (lazy-format aware). */
static int squfs_dir_decode_quantum(struct squfs_sb_info *sbi,
				    struct squfs_dirc *dc,
				    const u8 *img, __u32 lq)
{
	struct squfs_dir_quantum *dq = (struct squfs_dir_quantum *)img;
	u8 h[32];
	unsigned int used, off;

	if (squfs_quantum_all_zero(img)) {
		dc->unwritten[lq] = 1;
		return 0;
	}
	if (memcmp(dq->magic, "QNXDIR01", 8) != 0 ||
	    le32_to_cpu(dq->version) != 1)
		return -EIO;
	used = le32_to_cpu(dq->used_bytes);
	if (used > SQUFS_DIR_DATA_BYTES)
		return -EIO;
	if (le64_to_cpu(dq->ino) != dc->ino)
		return -EIO;
	if (squfs_hash_quantum(sbi->tfm, img,
			       offsetof(struct squfs_dir_quantum, streebog256),
			       h) != 0)
		return -EIO;
	if (memcmp(h, dq->streebog256, 32) != 0)
		return -EIO;
	/* structural walk of the packed entries */
	off = 0;
	while (off < used) {
		struct squfs_direntry_head eh;
		unsigned int total;

		if (used - off < sizeof(eh))
			return -EIO;
		memcpy(&eh, dq->entries + off, sizeof(eh));
		if (le16_to_cpu(eh.name_len) == 0 ||
		    used - off - sizeof(eh) < le16_to_cpu(eh.name_len))
			return -EIO;
		total = squfs_direntry_total(le16_to_cpu(eh.name_len));
		if (off + total > SQUFS_DIR_DATA_BYTES)
			return -EIO;
		off += total;
	}
	dc->unwritten[lq] = 0;
	return 0;
}

/* Load (or return) the cached directory of `ino`. Caller holds meta_lock. */
static int squfs_dir_load(struct super_block *sb, __u32 ino, struct squfs_dirc **out)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec = squfs_itab_get(sbi, ino);
	struct squfs_dirc *dc;
	__u32 e, q;

	list_for_each_entry(dc, &sbi->dirs, list)
		if (dc->ino == ino) {
			*out = dc;
			return 0;
		}
	if (!rec || le32_to_cpu(rec->state) != 1 ||
	    !S_ISDIR(le32_to_cpu(rec->mode)))
		return -EINVAL;
	dc = kzalloc(sizeof(*dc), GFP_NOFS);
	if (!dc)
		return -ENOMEM;
	dc->ino = ino;
	dc->extent_count = le32_to_cpu(rec->extent_count);
	for (e = 0; e < dc->extent_count; e++)
		dc->extents[e] = le32_to_cpu(rec->extents[e]);
	dc->nquanta = dc->extent_count * SQUFS_Q_PER_EXT;
	dc->img = kvmalloc((__u64)dc->nquanta * SQUFS_Q_BYTES, GFP_NOFS);
	dc->dirty = kcalloc(dc->nquanta, 1, GFP_NOFS);
	dc->unwritten = kcalloc(dc->nquanta, 1, GFP_NOFS);
	if (!dc->img || !dc->dirty || !dc->unwritten) {
		kvfree(dc->img);
		kfree(dc->dirty);
		kfree(dc->unwritten);
		kfree(dc);
		return -ENOMEM;
	}
	for (e = 0; e < dc->extent_count; e++) {
		if (dc->extents[e] >= sbi->extent_count) {
			int ret = -EIO;

			kvfree(dc->img);
			kfree(dc->dirty);
			kfree(dc->unwritten);
			kfree(dc);
			return ret;
		}
		for (q = 0; q < SQUFS_Q_PER_EXT; q++) {
			__u64 off = sbi->data_offset +
				(__u64)dc->extents[e] * SQUFS_EXT_BYTES +
				(__u64)q * SQUFS_Q_BYTES;
			u8 *img = dc->img + (__u64)(e * SQUFS_Q_PER_EXT + q) * SQUFS_Q_BYTES;
			int ret;

			ret = squfs_read_quantum(sb, off, img);
			if (ret == 0)
				ret = squfs_dir_decode_quantum(sbi, dc, img,
							       e * SQUFS_Q_PER_EXT + q);
			if (ret != 0) {
				kvfree(dc->img);
				kfree(dc->dirty);
				kfree(dc->unwritten);
				kfree(dc);
				return ret;
			}
		}
	}
	list_add(&dc->list, &sbi->dirs);
	*out = dc;
	return 0;
}

static void squfs_dir_evict(struct super_block *sb, __u32 ino)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_dirc *dc, *tmp;

	list_for_each_entry_safe(dc, tmp, &sbi->dirs, list)
		if (dc->ino == ino) {
			list_del(&dc->list);
			kvfree(dc->img);
			kfree(dc->dirty);
			kfree(dc->unwritten);
			kfree(dc);
		}
}

/* Reseal one in-memory quantum after a mutation. Caller holds meta_lock. */
static int squfs_dir_seal(struct squfs_sb_info *sbi, struct squfs_dirc *dc,
			  __u32 lq)
{
	struct squfs_dir_quantum *dq = (struct squfs_dir_quantum *)
		(dc->img + (__u64)lq * SQUFS_Q_BYTES);
	u8 h[32];
	unsigned int used, off;
	__u32 count = 0;

	/* walk entries to recompute used_bytes / entry_count */
	used = le32_to_cpu(dq->used_bytes);
	off = 0;
	while (off < used) {
		struct squfs_direntry_head eh;
		unsigned int total;

		if (used - off < sizeof(eh))
			return -EIO;
		memcpy(&eh, dq->entries + off, sizeof(eh));
		if (le16_to_cpu(eh.name_len) == 0)
			return -EIO;
		total = squfs_direntry_total(le16_to_cpu(eh.name_len));
		off += total;
		count++;
	}
	if (off != used)
		return -EIO;
	dq->entry_count = cpu_to_le32(count);
	if (squfs_hash_quantum(sbi->tfm, dc->img + (__u64)lq * SQUFS_Q_BYTES,
			       offsetof(struct squfs_dir_quantum, streebog256),
			       h) != 0)
		return -EIO;
	memcpy(dq->streebog256, h, 32);
	dc->unwritten[lq] = 0;
	dc->dirty[lq] = 1;
	return 0;
}

static int squfs_dir_lookup(struct squfs_sb_info *sbi, struct squfs_dirc *dc,
			    const char *name, unsigned int len, __u32 *ino_out)
{
	__u32 lq;

	for (lq = 0; lq < dc->nquanta; lq++) {
		struct squfs_dir_quantum *dq = (struct squfs_dir_quantum *)
			(dc->img + (__u64)lq * SQUFS_Q_BYTES);
		unsigned int used = le32_to_cpu(dq->used_bytes);
		unsigned int off = 0;
		u8 want_hash[32];

		if (squfs_hash(sbi->tfm, name, len, want_hash) != 0)
			return -EIO;
		while (off < used) {
			struct squfs_direntry_head eh;
			const char *ename;
			unsigned int total;

			if (used - off < sizeof(eh))
				return -EIO;
			memcpy(&eh, dq->entries + off, sizeof(eh));
			if (le16_to_cpu(eh.name_len) == 0 ||
			    used - off - sizeof(eh) < le16_to_cpu(eh.name_len))
				return -EIO;
			total = squfs_direntry_total(le16_to_cpu(eh.name_len));
			if (off + total > SQUFS_DIR_DATA_BYTES)
				return -EIO;
			ename = (const char *)dq->entries + off + sizeof(eh);
			if (le16_to_cpu(eh.name_len) == len &&
			    memcmp(eh.name_hash, want_hash, 32) == 0 &&
			    memcmp(ename, name, len) == 0) {
				*ino_out = le32_to_cpu(eh.ino);
				return 0;
			}
			off += total;
		}
	}
	return -ENOENT;
}

/* First-quantum-with-room search (mirrors Dir::insert/would_allocate). */
static int squfs_dir_grow(struct super_block *sb, struct squfs_dirc *dc)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec = squfs_itab_get(sbi, dc->ino);
	__u32 ext;
	u8 *nimg;
	u8 *ndirty;
	u8 *nunwr;
	__u32 oldq = dc->nquanta;
	int ret;

	if (dc->extent_count >= SQUFS_MAX_EXTENTS)
		return -ENOSPC;
	if (sbi->bm_used >= sbi->extent_count)
		return -ENOSPC;
	ret = squfs_bm_alloc(sbi, &ext);
	if (ret != 0)
		return ret;
	dc->extents[dc->extent_count++] = ext;
	dc->nquanta = dc->extent_count * SQUFS_Q_PER_EXT;
	nimg = kvmalloc((__u64)dc->nquanta * SQUFS_Q_BYTES, GFP_NOFS);
	ndirty = kcalloc(dc->nquanta, 1, GFP_NOFS);
	nunwr = kcalloc(dc->nquanta, 1, GFP_NOFS);
	if (!nimg || !ndirty || !nunwr) {
		kvfree(nimg);
		kfree(ndirty);
		kfree(nunwr);
		return -ENOMEM;
	}
	memcpy(nimg, dc->img, (__u64)oldq * SQUFS_Q_BYTES);
	memcpy(ndirty, dc->dirty, oldq);
	memcpy(nunwr, dc->unwritten, oldq);
	memset(nimg + (__u64)oldq * SQUFS_Q_BYTES, 0,
	       (__u64)(dc->nquanta - oldq) * SQUFS_Q_BYTES);
	memset(nunwr + oldq, 1, dc->nquanta - oldq); /* fresh extent: lazy format */
	kvfree(dc->img);
	kfree(dc->dirty);
	kfree(dc->unwritten);
	dc->img = nimg;
	dc->dirty = ndirty;
	dc->unwritten = nunwr;

	/* the on-disk inode record carries the new extent list */
	if (rec) {
		__u32 e;

		for (e = 0; e < dc->extent_count; e++)
			rec->extents[e] = cpu_to_le32(dc->extents[e]);
		rec->extent_count = cpu_to_le32(dc->extent_count);
		squfs_itab_mark_dirty(sbi, dc->ino);
	}
	return 0;
}

/*
 * Insert an entry. Space/growth failures are reported BEFORE any mutation
 * (caller pre-checks with squfs_dir_can_fit), so this cannot fail halfway.
 */
static int squfs_dir_insert(struct super_block *sb, struct squfs_dirc *dc,
			    const char *name, unsigned int len,
			    __u32 ino, __u32 flags)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec = squfs_itab_get(sbi, dc->ino);
	struct squfs_dir_quantum *dq;
	struct squfs_direntry_head eh;
	unsigned int total = squfs_direntry_total(len);
	__u32 lq, target = dc->nquanta;

	for (lq = 0; lq < dc->nquanta; lq++)
		if (squfs_dir_q_used(dc, lq) + total <= SQUFS_DIR_DATA_BYTES) {
			target = lq;
			break;
		}
	if (target == dc->nquanta) {
		int ret = squfs_dir_grow(sb, dc);

		if (ret != 0)
			return ret;
		target = (dc->extent_count - 1) * SQUFS_Q_PER_EXT;
	}
	dq = (struct squfs_dir_quantum *)(dc->img + (__u64)target * SQUFS_Q_BYTES);
	if (dc->unwritten[target]) {
		/* fresh lazy-format quantum: build the header first */
		memset(dq, 0, sizeof(*dq));
		memcpy(dq->magic, "QNXDIR01", 8);
		dq->version = cpu_to_le32(1);
		dq->flags = 0;
		dq->ino = cpu_to_le64(dc->ino);
		dc->unwritten[target] = 0;
	}
	memset(&eh, 0, sizeof(eh));
	eh.ino = cpu_to_le32(ino);
	eh.name_len = cpu_to_le16(len);
	eh.flags = cpu_to_le16(flags);
	if (squfs_hash(sbi->tfm, name, len, eh.name_hash) != 0)
		return -EIO;
	{
		unsigned int used = le32_to_cpu(dq->used_bytes);

		memcpy(dq->entries + used, &eh, sizeof(eh));
		memcpy(dq->entries + used + sizeof(eh), name, len);
		dq->used_bytes = cpu_to_le32(used + total);
	}
	if (rec) {
		__u64 now = ktime_get_real_seconds();

		rec->size = cpu_to_le64(le64_to_cpu(rec->size) + total);
		rec->mtime = cpu_to_le64(now);
		rec->ctime = cpu_to_le64(now);
		squfs_itab_mark_dirty(sbi, dc->ino);
	}
	return squfs_dir_seal(sbi, dc, target);
}

static int squfs_dir_remove(struct super_block *sb, struct squfs_dirc *dc,
			    const char *name, unsigned int len, __u32 *ino_out)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec = squfs_itab_get(sbi, dc->ino);
	u8 want_hash[32];
	__u32 lq;

	if (squfs_hash(sbi->tfm, name, len, want_hash) != 0)
		return -EIO;
	for (lq = 0; lq < dc->nquanta; lq++) {
		struct squfs_dir_quantum *dq = (struct squfs_dir_quantum *)
			(dc->img + (__u64)lq * SQUFS_Q_BYTES);
		unsigned int used = le32_to_cpu(dq->used_bytes);
		unsigned int off = 0;

		while (off < used) {
			struct squfs_direntry_head eh;
			const char *ename;
			unsigned int total;

			if (used - off < sizeof(eh))
				return -EIO;
			memcpy(&eh, dq->entries + off, sizeof(eh));
			if (le16_to_cpu(eh.name_len) == 0 ||
			    used - off - sizeof(eh) < le16_to_cpu(eh.name_len))
				return -EIO;
			total = squfs_direntry_total(le16_to_cpu(eh.name_len));
			if (off + total > SQUFS_DIR_DATA_BYTES)
				return -EIO;
			ename = (const char *)dq->entries + off + sizeof(eh);
			if (le16_to_cpu(eh.name_len) == len &&
			    memcmp(eh.name_hash, want_hash, 32) == 0 &&
			    memcmp(ename, name, len) == 0) {
				/* compact the quantum */
				memmove(dq->entries + off, dq->entries + off + total,
					used - off - total);
				dq->used_bytes = cpu_to_le32(used - total);
				if (ino_out)
					*ino_out = le32_to_cpu(eh.ino);
				if (rec) {
					__u64 now = ktime_get_real_seconds();

					rec->size = cpu_to_le64(le64_to_cpu(rec->size) - total);
					rec->mtime = cpu_to_le64(now);
					rec->ctime = cpu_to_le64(now);
					squfs_itab_mark_dirty(sbi, dc->ino);
				}
				return squfs_dir_seal(sbi, dc, lq);
			}
			off += total;
		}
	}
	return -ENOENT;
}

static bool squfs_dir_can_fit(struct squfs_sb_info *sbi, struct squfs_dirc *dc,
			      unsigned int entry_bytes)
{
	__u32 lq;

	if (entry_bytes > SQUFS_DIR_DATA_BYTES)
		return false;
	for (lq = 0; lq < dc->nquanta; lq++)
		if (SQUFS_DIR_DATA_BYTES - squfs_dir_q_used(dc, lq) >= entry_bytes)
			return true;
	return dc->extent_count < SQUFS_MAX_EXTENTS;
}

static bool squfs_dir_would_allocate(struct squfs_sb_info *sbi,
				     struct squfs_dirc *dc,
				     unsigned int entry_bytes)
{
	__u32 lq;

	if (entry_bytes > SQUFS_DIR_DATA_BYTES)
		return false;
	for (lq = 0; lq < dc->nquanta; lq++)
		if (squfs_dir_q_used(dc, lq) + entry_bytes <= SQUFS_DIR_DATA_BYTES)
			return false;
	return dc->extent_count < SQUFS_MAX_EXTENTS;
}

static bool squfs_dir_would_fit_after_remove(struct squfs_sb_info *sbi,
					     struct squfs_dirc *dc,
					     const char *name, unsigned int len,
					     unsigned int new_entry_bytes,
					     __u32 *src_q_out)
{
	u8 want_hash[32];
	__u32 lq;
	int src_q = -1;
	unsigned int src_bytes = 0;

	if (new_entry_bytes > SQUFS_DIR_DATA_BYTES)
		return false;
	if (squfs_hash(sbi->tfm, name, len, want_hash) != 0)
		return false;
	for (lq = 0; lq < dc->nquanta; lq++) {
		struct squfs_dir_quantum *dq = (struct squfs_dir_quantum *)
			(dc->img + (__u64)lq * SQUFS_Q_BYTES);
		unsigned int used = le32_to_cpu(dq->used_bytes);
		unsigned int off = 0;

		while (off < used) {
			struct squfs_direntry_head eh;
			const char *ename;
			unsigned int total;

			if (used - off < sizeof(eh))
				return false;
			memcpy(&eh, dq->entries + off, sizeof(eh));
			if (le16_to_cpu(eh.name_len) == 0 ||
			    used - off - sizeof(eh) < le16_to_cpu(eh.name_len))
				return false;
			total = squfs_direntry_total(le16_to_cpu(eh.name_len));
			if (off + total > SQUFS_DIR_DATA_BYTES)
				return false;
			ename = (const char *)dq->entries + off + sizeof(eh);
			if (le16_to_cpu(eh.name_len) == len &&
			    memcmp(eh.name_hash, want_hash, 32) == 0 &&
			    memcmp(ename, name, len) == 0) {
				src_q = lq;
				src_bytes = total;
			}
			off += total;
		}
	}
	if (src_q < 0)
		return false;
	for (lq = 0; lq < dc->nquanta; lq++) {
		unsigned int room = SQUFS_DIR_DATA_BYTES - squfs_dir_q_used(dc, lq);

		if (lq == (__u32)src_q)
			room += src_bytes;
		if (room >= new_entry_bytes) {
			*src_q_out = src_q;
			return true;
		}
	}
	return dc->extent_count < SQUFS_MAX_EXTENTS;
}

static unsigned int squfs_dir_entry_count(struct squfs_dirc *dc)
{
	__u32 lq;
	unsigned int n = 0;

	for (lq = 0; lq < dc->nquanta; lq++)
		n += le32_to_cpu(((struct squfs_dir_quantum *)
				  (dc->img + (__u64)lq * SQUFS_Q_BYTES))->entry_count);
	return n;
}

/* ------------------------------------------------------------------ */
/* inode construction from the in-memory table.                        */
/* ------------------------------------------------------------------ */
static void squfs_refresh_inode(struct inode *inode)
{
	struct squfs_sb_info *sbi = inode->i_sb->s_fs_info;
	struct squfs_inode_info *ci = SQUFS_I(inode);
	struct squfs_inode *rec = squfs_itab_get(sbi, inode->i_ino);

	if (!rec)
		return;
	ci->raw = *rec;
	inode->i_mode = le32_to_cpu(rec->mode);
	i_size_write(inode, le64_to_cpu(rec->size));
	inode->i_blocks = (__u64)le32_to_cpu(rec->extent_count) *
		(SQUFS_EXT_BYTES / 512);
	set_nlink(inode, le32_to_cpu(rec->nlink));
	inode->i_atime.tv_sec = le64_to_cpu(rec->atime);
	inode->i_atime.tv_nsec = 0;
	inode->i_mtime.tv_sec = le64_to_cpu(rec->mtime);
	inode->i_mtime.tv_nsec = 0;
	inode->i_ctime.tv_sec = le64_to_cpu(rec->ctime);
	inode->i_ctime.tv_nsec = 0;
}

/* Sync a cached VFS inode with the table after a metadata operation. */
static void squfs_touch_cached_inode(struct super_block *sb, __u32 ino_nr)
{
	struct inode *inode = ilookup(sb, ino_nr);

	if (!inode)
		return;
	squfs_refresh_inode(inode);
	iput(inode);
}

static struct inode *squfs_iget(struct super_block *sb, __u32 ino_nr)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec;
	struct inode *inode;
	struct squfs_inode_info *ci;
	umode_t mode;

	if (ino_nr == 0 || ino_nr >= sbi->inode_count)
		return ERR_PTR(-EIO);
	rec = &sbi->itable[ino_nr];
	if (squfs_inode_free(rec))
		return ERR_PTR(-EIO);
	inode = iget_locked(sb, ino_nr);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!(inode->i_state & I_NEW))
		return inode;
	ci = SQUFS_I(inode);
	ci->raw = *rec;
	inode->i_uid = make_kuid(&init_user_ns, le32_to_cpu(rec->uid));
	inode->i_gid = make_kgid(&init_user_ns, le32_to_cpu(rec->gid));

	mode = le32_to_cpu(rec->mode);
	inode->i_mode = mode;
	set_nlink(inode, le32_to_cpu(rec->nlink));
	i_size_write(inode, le64_to_cpu(rec->size));
	inode->i_blocks = (__u64)le32_to_cpu(rec->extent_count) *
		(SQUFS_EXT_BYTES / 512);
	inode->i_atime.tv_sec = le64_to_cpu(rec->atime);
	inode->i_atime.tv_nsec = 0;
	inode->i_mtime.tv_sec = le64_to_cpu(rec->mtime);
	inode->i_mtime.tv_nsec = 0;
	inode->i_ctime.tv_sec = le64_to_cpu(rec->ctime);
	inode->i_ctime.tv_nsec = 0;

	if (S_ISDIR(mode)) {
		inode->i_op = &squfs_dir_inode_operations;
		inode->i_fop = &squfs_dir_operations;
	} else if (S_ISREG(mode)) {
		inode->i_op = &squfs_file_inode_operations;
		inode->i_fop = &squfs_file_operations;
		inode->i_mapping->a_ops = &squfs_address_operations;
	} else {
		iget_failed(inode);
		return ERR_PTR(-EIO); /* rev1 stores only regular files and directories */
	}
	unlock_new_inode(inode);
	return inode;
}

static bool squfs_valid_leaf(const struct qstr *name)
{
	if (name->len == 0 || name->len > SQUFS_MAX_NAME)
		return false;
	if ((name->len == 1 && name->name[0] == '.') ||
	    (name->len == 2 && name->name[0] == '.' && name->name[1] == '.'))
		return false;
	return true;
}

static __u64 squfs_now(void)
{
	return ktime_get_real_seconds();
}

/*
 * Allocate a fresh inode in the table and instantiate it. Caller holds
 * meta_lock and has pre-checked the free-slot and parent-dir capacity.
 */
static struct inode *squfs_new_inode(struct inode *dir, umode_t mode)
{
	struct super_block *sb = dir->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec;
	struct inode *inode;
	__u32 ino;
	__u64 now = squfs_now();

	if (squfs_itab_alloc(sbi, &ino) != 0)
		return ERR_PTR(-ENOSPC);
	rec = squfs_itab_get(sbi, ino);
	rec->mode = cpu_to_le32(mode);
	rec->uid = cpu_to_le32(from_kuid(&init_user_ns, current_fsuid()));
	rec->gid = cpu_to_le32(from_kgid(&init_user_ns, current_fsgid()));
	rec->size = 0;
	rec->atime = cpu_to_le64(now);
	rec->mtime = cpu_to_le64(now);
	rec->ctime = cpu_to_le64(now);
	rec->nlink = cpu_to_le32(1);
	squfs_itab_mark_dirty(sbi, ino);

	inode = squfs_iget(sb, ino);
	if (IS_ERR(inode)) {
		squfs_itab_release(sbi, ino);
		return inode;
	}
	return inode;
}

/* Free the data extents of an inode whose nlink reached 0. */
static void squfs_free_inode_extents(struct squfs_sb_info *sbi,
				     struct squfs_inode *rec)
{
	__u32 e, ec = le32_to_cpu(rec->extent_count);

	for (e = 0; e < ec; e++) {
		__u32 ext = le32_to_cpu(rec->extents[e]);

		if (ext != SQUFS_EXT_NONE)
			squfs_bm_clear(sbi, ext);
		rec->extents[e] = cpu_to_le32(SQUFS_EXT_NONE);
	}
	rec->extent_count = 0;
}

/* ------------------------------------------------------------------ */
/* Namespace operations (squfs::Fs semantics, rev1 op invariant: all   */
/* failures are detected before the first mutation).                   */
/* ------------------------------------------------------------------ */
static struct dentry *squfs_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags)
{
	struct squfs_sb_info *sbi = dir->i_sb->s_fs_info;
	struct squfs_dirc *dc;
	struct inode *inode;
	__u32 ino_nr = 0;
	int ret;

	if (flags & LOOKUP_RCU)
		return ERR_PTR(-ECHILD);
	mutex_lock(&sbi->meta_lock);
	ret = squfs_dir_load(dir->i_sb, dir->i_ino, &dc);
	if (ret == 0)
		ret = squfs_dir_lookup(sbi, dc, dentry->d_name.name,
				       dentry->d_name.len, &ino_nr);
	mutex_unlock(&sbi->meta_lock);
	if (ret == -ENOENT)
		return NULL; /* negative dentry */
	if (ret != 0)
		return ERR_PTR(ret);
	inode = squfs_iget(dir->i_sb, ino_nr);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	return d_splice_alias(inode, dentry);
}

static int squfs_mknod_like(struct inode *dir, struct dentry *dentry,
			    umode_t mode)
{
	struct squfs_sb_info *sbi = dir->i_sb->s_fs_info;
	struct squfs_dirc *dc;
	struct inode *inode;
	unsigned int total;
	bool is_dir = S_ISDIR(mode);
	__u32 flags = is_dir ? SQUFS_ENT_F_DIR : SQUFS_ENT_F_REG;
	int ret = 0;

	if (!squfs_valid_leaf(&dentry->d_name))
		return -EINVAL;
	mutex_lock(&sbi->meta_lock);
	ret = squfs_dir_load(dir->i_sb, dir->i_ino, &dc);
	if (ret != 0)
		goto out;
	ret = squfs_dir_lookup(sbi, dc, dentry->d_name.name, dentry->d_name.len,
			       &(__u32){ 0 });
	if (ret == 0) {
		ret = -EEXIST;
		goto out;
	}
	if (ret != -ENOENT)
		goto out;
	total = squfs_direntry_total(dentry->d_name.len);
	if (sbi->inode_used >= sbi->inode_count - 1) {
		ret = -ENOSPC;
		goto out;
	}
	if (!squfs_dir_can_fit(sbi, dc, total)) {
		ret = -ENOSPC;
		goto out;
	}
	if (squfs_dir_would_allocate(sbi, dc, total) &&
	    sbi->bm_used >= sbi->extent_count) {
		ret = -ENOSPC;
		goto out;
	}
	inode = squfs_new_inode(dir, mode);
	if (IS_ERR(inode)) {
		ret = PTR_ERR(inode);
		goto out;
	}
	if (is_dir) {
		struct squfs_inode *prec = squfs_itab_get(sbi, dir->i_ino);

		if (prec) {
			prec->nlink = cpu_to_le32(le32_to_cpu(prec->nlink) + 1);
			prec->ctime = cpu_to_le64(squfs_now());
			squfs_itab_mark_dirty(sbi, dir->i_ino);
		}
	}
	ret = squfs_dir_insert(dir->i_sb, dc, dentry->d_name.name,
			       dentry->d_name.len, inode->i_ino, flags);
	if (ret != 0) {
		squfs_itab_release(sbi, inode->i_ino);
		iput(inode);
		goto out;
	}
	ret = squfs_commit(dir->i_sb);
	if (ret != 0) {
		squfs_itab_release(sbi, inode->i_ino);
		iput(inode);
		goto out;
	}
	squfs_touch_cached_inode(dir->i_sb, dir->i_ino);
	mutex_unlock(&sbi->meta_lock);
	d_instantiate(dentry, inode);
	return 0;

out:
	mutex_unlock(&sbi->meta_lock);
	return ret;
}

static int squfs_create(struct user_namespace *mnt_userns, struct inode *dir,
			struct dentry *dentry, umode_t mode, bool excl)
{
	return squfs_mknod_like(dir, dentry, S_IFREG | (mode & 07777));
}

static int squfs_mkdir(struct user_namespace *mnt_userns, struct inode *dir,
		       struct dentry *dentry, umode_t mode)
{
	return squfs_mknod_like(dir, dentry, S_IFDIR | (mode & 07777));
}

static int squfs_unlink(struct inode *dir, struct dentry *dentry)
{
	struct super_block *sb = dir->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_dirc *dc;
	struct squfs_inode *rec;
	struct inode *inode = d_inode(dentry);
	__u32 ino;
	int ret;

	mutex_lock(&sbi->meta_lock);
	ret = squfs_dir_load(sb, dir->i_ino, &dc);
	if (ret != 0)
		goto out;
	ret = squfs_dir_remove(sb, dc, dentry->d_name.name, dentry->d_name.len,
			       &ino);
	if (ret != 0)
		goto out;
	if (ino != inode->i_ino) {
		ret = -EIO; /* directory changed under us */
		goto out;
	}
	rec = squfs_itab_get(sbi, ino);
	if (!rec) {
		ret = -ENOENT;
		goto out;
	}
	if (le32_to_cpu(rec->nlink) > 0)
		rec->nlink = cpu_to_le32(le32_to_cpu(rec->nlink) - 1);
	rec->ctime = cpu_to_le64(squfs_now());
	if (S_ISDIR(inode->i_mode)) {
		/*
		 * rmdir through the shared tail: the parent loses a subdirectory,
		 * and the directory inode is released unconditionally - the entry
		 * removal is the authoritative event. (Its nlink may be drifted
		 * above 1: rev1 does not rebalance subdir counts on rename, so the
		 * nlink==0 test alone would leak the inode and its extents.)
		 */
		struct squfs_inode *prec = squfs_itab_get(sbi, dir->i_ino);

		if (prec && le32_to_cpu(prec->nlink) > 1) {
			prec->nlink = cpu_to_le32(le32_to_cpu(prec->nlink) - 1);
			prec->ctime = cpu_to_le64(squfs_now());
			squfs_itab_mark_dirty(sbi, dir->i_ino);
		}
		squfs_free_inode_extents(sbi, rec);
		squfs_itab_release(sbi, ino);
		squfs_dir_evict(sb, ino);
	} else if (le32_to_cpu(rec->nlink) == 0) {
		squfs_free_inode_extents(sbi, rec);
		squfs_itab_release(sbi, ino);
		squfs_dir_evict(sb, ino);
	} else {
		squfs_itab_mark_dirty(sbi, ino);
	}
	ret = squfs_commit(sb);
	if (ret != 0)
		goto out;
	squfs_touch_cached_inode(sb, dir->i_ino);
	squfs_touch_cached_inode(sb, ino);
out:
	mutex_unlock(&sbi->meta_lock);
	return ret;
}

static int squfs_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct super_block *sb = dir->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_dirc *dc;
	int ret;

	mutex_lock(&sbi->meta_lock);
	ret = squfs_dir_load(sb, d_inode(dentry)->i_ino, &dc);
	if (ret != 0)
		goto out;
	if (squfs_dir_entry_count(dc) != 0) {
		ret = -ENOTEMPTY;
		goto out;
	}
	mutex_unlock(&sbi->meta_lock);
	/* same tail as unlink (the target is an empty directory) */
	return squfs_unlink(dir, dentry);
out:
	mutex_unlock(&sbi->meta_lock);
	return ret;
}

static int squfs_link(struct dentry *old_dentry, struct inode *dir,
		      struct dentry *dentry)
{
	struct super_block *sb = dir->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct inode *inode = d_inode(old_dentry);
	struct squfs_dirc *dc;
	struct squfs_inode *rec;
	unsigned int total;
	int ret;

	if (!squfs_valid_leaf(&dentry->d_name))
		return -EINVAL;
	mutex_lock(&sbi->meta_lock);
	ret = squfs_dir_load(sb, dir->i_ino, &dc);
	if (ret != 0)
		goto out;
	ret = squfs_dir_lookup(sbi, dc, dentry->d_name.name, dentry->d_name.len,
			       &(__u32){ 0 });
	if (ret == 0) {
		ret = -EEXIST;
		goto out;
	}
	if (ret != -ENOENT)
		goto out;
	total = squfs_direntry_total(dentry->d_name.len);
	if (!squfs_dir_can_fit(sbi, dc, total)) {
		ret = -ENOSPC;
		goto out;
	}
	if (squfs_dir_would_allocate(sbi, dc, total) &&
	    sbi->bm_used >= sbi->extent_count) {
		ret = -ENOSPC;
		goto out;
	}
	rec = squfs_itab_get(sbi, inode->i_ino);
	if (!rec) {
		ret = -ENOENT;
		goto out;
	}
	rec->nlink = cpu_to_le32(le32_to_cpu(rec->nlink) + 1);
	rec->ctime = cpu_to_le64(squfs_now());
	squfs_itab_mark_dirty(sbi, inode->i_ino);
	ret = squfs_dir_insert(sb, dc, dentry->d_name.name, dentry->d_name.len,
			       inode->i_ino, SQUFS_ENT_F_REG);
	if (ret != 0)
		goto out;
	ret = squfs_commit(sb);
	if (ret != 0)
		goto out;
	squfs_touch_cached_inode(sb, inode->i_ino);
	squfs_touch_cached_inode(sb, dir->i_ino);
	mutex_unlock(&sbi->meta_lock);
	d_instantiate(dentry, inode);
	ihold(inode);
	return 0;
out:
	mutex_unlock(&sbi->meta_lock);
	return ret;
}

static int squfs_rename(struct user_namespace *mnt_userns,
			struct inode *old_dir, struct dentry *old_dentry,
			struct inode *new_dir, struct dentry *new_dentry,
			unsigned int flags)
{
	struct super_block *sb = old_dir->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct inode *src = d_inode(old_dentry);
	struct inode *dst = d_inode(new_dentry);
	struct squfs_dirc *src_dc, *dst_dc;
	struct squfs_inode *rec;
	unsigned int total;
	__u32 moved_ino, dropped, src_q = 0;
	int ret;

	if (flags & (RENAME_EXCHANGE | RENAME_WHITEOUT))
		return -EOPNOTSUPP;
	if (!squfs_valid_leaf(&new_dentry->d_name))
		return -EINVAL;
	if ((flags & RENAME_NOREPLACE) && dst)
		return -EEXIST;
	if (src->i_ino == SQUFS_ROOT_INO)
		return -EINVAL;
	if (dst) {
		if (S_ISDIR(dst->i_mode))
			return -EINVAL; /* never replace a directory (rev1) */
		if (dst->i_ino == SQUFS_ROOT_INO)
			return -EINVAL;
	}
	if (old_dir == new_dir && old_dentry == new_dentry)
		return 0;
	if (old_dir == new_dir &&
	    old_dentry->d_name.len == new_dentry->d_name.len &&
	    memcmp(old_dentry->d_name.name, new_dentry->d_name.name,
		   old_dentry->d_name.len) == 0)
		return 0; /* rename to itself: no-op */
	/* a directory must not move into itself or its descendants */
	if (S_ISDIR(src->i_mode)) {
		struct dentry *root = sb->s_root;
		struct dentry *d;

		for (d = new_dentry->d_parent; d; d = d->d_parent) {
			if (d == old_dentry)
				return -EINVAL;
			if (d == root)
				break;
		}
	}

	mutex_lock(&sbi->meta_lock);
	ret = squfs_dir_load(sb, old_dir->i_ino, &src_dc);
	if (ret != 0)
		goto out;
	ret = squfs_dir_load(sb, new_dir->i_ino, &dst_dc);
	if (ret != 0)
		goto out;
	total = squfs_direntry_total(new_dentry->d_name.len);
	if (old_dir == new_dir) {
		/* precise first-fit simulation before any mutation */
		if (!squfs_dir_would_fit_after_remove(sbi, src_dc,
						      old_dentry->d_name.name,
						      old_dentry->d_name.len,
						      total, &src_q)) {
			ret = -ENOSPC;
			goto out;
		}
	} else {
		if (!squfs_dir_can_fit(sbi, dst_dc, total)) {
			ret = -ENOSPC;
			goto out;
		}
		if (squfs_dir_would_allocate(sbi, dst_dc, total) &&
		    sbi->bm_used >= sbi->extent_count) {
			ret = -ENOSPC;
			goto out;
		}
	}
	ret = squfs_dir_remove(sb, src_dc, old_dentry->d_name.name,
			       old_dentry->d_name.len, &moved_ino);
	if (ret != 0)
		goto out;
	if (moved_ino != src->i_ino) {
		ret = -EIO;
		goto out;
	}
	if (dst) {
		ret = squfs_dir_remove(sb, dst_dc, new_dentry->d_name.name,
				       new_dentry->d_name.len, &dropped);
		if (ret != 0) {
			ret = -EIO;
			goto out;
		}
		if (dropped != dst->i_ino) {
			ret = -EIO;
			goto out;
		}
		rec = squfs_itab_get(sbi, dropped);
		if (!rec) {
			ret = -ENOENT;
			goto out;
		}
		if (le32_to_cpu(rec->nlink) > 0)
			rec->nlink = cpu_to_le32(le32_to_cpu(rec->nlink) - 1);
		if (le32_to_cpu(rec->nlink) == 0) {
			squfs_free_inode_extents(sbi, rec);
			squfs_itab_release(sbi, dropped);
			squfs_dir_evict(sb, dropped);
		} else {
			rec->ctime = cpu_to_le64(squfs_now());
			squfs_itab_mark_dirty(sbi, dropped);
		}
	}
	rec = squfs_itab_get(sbi, moved_ino);
	if (!rec) {
		ret = -EIO;
		goto out;
	}
	ret = squfs_dir_insert(sb, dst_dc, new_dentry->d_name.name,
			       new_dentry->d_name.len, moved_ino,
			       S_ISDIR(le32_to_cpu(rec->mode)) ?
			       SQUFS_ENT_F_DIR : SQUFS_ENT_F_REG);
	if (ret != 0)
		goto out; /* pre-validated: cannot fail */
	rec->ctime = cpu_to_le64(squfs_now());
	squfs_itab_mark_dirty(sbi, moved_ino);
	ret = squfs_commit(sb);
	if (ret != 0)
		goto out;
	squfs_touch_cached_inode(sb, old_dir->i_ino);
	if (new_dir->i_ino != old_dir->i_ino)
		squfs_touch_cached_inode(sb, new_dir->i_ino);
	squfs_touch_cached_inode(sb, moved_ino);
	if (dst)
		squfs_touch_cached_inode(sb, dst->i_ino);
	mutex_unlock(&sbi->meta_lock);
	return 0;
out:
	mutex_unlock(&sbi->meta_lock);
	return ret;
}

static int squfs_getattr(struct user_namespace *mnt_userns,
			 const struct path *path, struct kstat *stat,
			 u32 request_mask, unsigned int query_flags)
{
	generic_fillattr(mnt_userns, d_inode(path->dentry), stat);
	return 0;
}

/* Truncate/grow: extents are reallocated in the table and committed before
 * the caller cuts the page cache (crash-safe order, mirroring
 * squfs::Fs::truncate). Caller holds meta_lock; truncate_setsize runs AFTER
 * the lock is dropped (page-lock -> meta_lock ordering must hold). */
static int squfs_truncate(struct inode *inode, __u64 newsize)
{
	struct super_block *sb = inode->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec = squfs_itab_get(sbi, inode->i_ino);
	struct squfs_inode_info *ci = SQUFS_I(inode);
	__u32 new_count, e, ec;
	__u64 now = squfs_now();
	int ret = 0;

	if (!rec)
		return -ENOENT;
	if (S_ISDIR(le32_to_cpu(rec->mode)))
		return -EISDIR;
	if (!S_ISREG(le32_to_cpu(rec->mode)))
		return -EINVAL;
	if (newsize > SQUFS_MAX_FILE_BYTES)
		return -EINVAL;
	new_count = (__u32)((newsize + SQUFS_EXT_BYTES - 1) / SQUFS_EXT_BYTES);
	ec = le32_to_cpu(rec->extent_count);
	if (new_count > ec) {
		__u32 need = new_count - ec;

		if (sbi->bm_used + need > sbi->extent_count)
			return -ENOSPC;
		for (e = ec; e < new_count; e++) {
			__u32 ext;

			ret = squfs_bm_alloc(sbi, &ext);
			if (ret != 0)
				return ret; /* pre-checked: unreachable */
			rec->extents[e] = cpu_to_le32(ext);
		}
	} else if (new_count < ec) {
		for (e = new_count; e < ec; e++) {
			__u32 ext = le32_to_cpu(rec->extents[e]);

			if (ext != SQUFS_EXT_NONE)
				squfs_bm_clear(sbi, ext);
			rec->extents[e] = cpu_to_le32(SQUFS_EXT_NONE);
		}
	}
	for (e = new_count; e < SQUFS_MAX_EXTENTS; e++)
		rec->extents[e] = cpu_to_le32(SQUFS_EXT_NONE);
	rec->extent_count = cpu_to_le32(new_count);
	rec->size = cpu_to_le64(newsize);
	rec->mtime = cpu_to_le64(now);
	rec->ctime = cpu_to_le64(now);
	squfs_itab_mark_dirty(sbi, inode->i_ino);
	ret = squfs_commit(sb);
	if (ret != 0)
		return ret;
	/* refresh the cached copy + VFS size before the caller cuts pages */
	ci->raw = *rec;
	i_size_write(inode, newsize);
	inode->i_blocks = (__u64)new_count * (SQUFS_EXT_BYTES / 512);
	return 0;
}

static int squfs_setattr(struct user_namespace *mnt_userns,
			 struct dentry *dentry, struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct squfs_sb_info *sbi = inode->i_sb->s_fs_info;
	struct squfs_inode *rec;
	bool trunc = (attr->ia_valid & ATTR_SIZE) &&
		     attr->ia_size != i_size_read(inode);
	int ret;

	ret = setattr_prepare(mnt_userns, dentry, attr);
	if (ret)
		return ret;
	if (trunc) {
		mutex_lock(&sbi->meta_lock);
		ret = squfs_truncate(inode, attr->ia_size);
		mutex_unlock(&sbi->meta_lock);
		if (ret)
			return ret;
	}
	mutex_lock(&sbi->meta_lock);
	rec = squfs_itab_get(sbi, inode->i_ino);
	if (rec) {
		setattr_copy(mnt_userns, inode, attr);
		rec->mode = cpu_to_le32(inode->i_mode);
		rec->uid = cpu_to_le32(from_kuid(&init_user_ns, inode->i_uid));
		rec->gid = cpu_to_le32(from_kgid(&init_user_ns, inode->i_gid));
		rec->size = cpu_to_le64(i_size_read(inode));
		rec->ctime = cpu_to_le64(inode->i_ctime.tv_sec);
		rec->mtime = cpu_to_le64(inode->i_mtime.tv_sec);
		rec->atime = cpu_to_le64(inode->i_atime.tv_sec);
		squfs_itab_mark_dirty(sbi, inode->i_ino);
		squfs_commit(inode->i_sb);
	}
	mutex_unlock(&sbi->meta_lock);
	if (trunc)
		truncate_setsize(inode, i_size_read(inode));
	return 0;
}

static const struct inode_operations squfs_dir_inode_operations = {
	.lookup = squfs_lookup,
	.create = squfs_create,
	.mkdir = squfs_mkdir,
	.unlink = squfs_unlink,
	.rmdir = squfs_rmdir,
	.rename = squfs_rename,
	.link = squfs_link,
	.getattr = squfs_getattr,
	.setattr = squfs_setattr,
};

static const struct inode_operations squfs_file_inode_operations = {
	.getattr = squfs_getattr,
	.setattr = squfs_setattr,
};

/* ------------------------------------------------------------------ */
/* readdir: ctx->pos = 2 (after virtual "." "..") + q*8064 + byte off. */
/* ------------------------------------------------------------------ */
struct squfs_readdir_arg {
	struct dir_context *ctx;
};

static int squfs_readdir_emit(const char *name, unsigned int len,
			      __u32 ino, __u16 flags, void *arg_)
{
	struct dir_context *ctx = arg_;
	unsigned int dtype = DT_UNKNOWN;

	if (flags & SQUFS_ENT_F_DIR)
		dtype = DT_DIR;
	else if (flags & SQUFS_ENT_F_REG)
		dtype = DT_REG;
	return !dir_emit(ctx, name, len, ino, dtype);
}

static int squfs_readdir_walk(struct squfs_dirc *dc, unsigned int *pos,
			      int (*emit)(const char *name, unsigned int len,
					  __u32 ino, __u16 flags, void *arg),
			      void *arg)
{
	unsigned int lq = *pos / SQUFS_DIR_DATA_BYTES;
	unsigned int off = *pos % SQUFS_DIR_DATA_BYTES;

	while (lq < dc->nquanta) {
		struct squfs_dir_quantum *dq = (struct squfs_dir_quantum *)
			(dc->img + (__u64)lq * SQUFS_Q_BYTES);
		unsigned int used = le32_to_cpu(dq->used_bytes);

		while (off < used) {
			struct squfs_direntry_head eh;
			const char *name;
			unsigned int total;

			if (used - off < sizeof(eh))
				return -EIO;
			memcpy(&eh, dq->entries + off, sizeof(eh));
			if (le16_to_cpu(eh.name_len) == 0 ||
			    used - off - sizeof(eh) < le16_to_cpu(eh.name_len))
				return -EIO;
			total = squfs_direntry_total(le16_to_cpu(eh.name_len));
			if (off + total > SQUFS_DIR_DATA_BYTES)
				return -EIO;
			name = (const char *)dq->entries + off + sizeof(eh);
			if (emit && emit(name, le16_to_cpu(eh.name_len),
					 le32_to_cpu(eh.ino), le16_to_cpu(eh.flags),
					 arg)) {
				*pos = lq * SQUFS_DIR_DATA_BYTES + off;
				return 1;
			}
			off += total;
		}
		lq++;
		off = 0;
	}
	*pos = lq * SQUFS_DIR_DATA_BYTES;
	return 0;
}

static int squfs_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct squfs_sb_info *sbi = dir->i_sb->s_fs_info;
	struct squfs_dirc *dc;
	int ret;

	if (!dir_emit_dots(file, ctx))
		return 0;
	mutex_lock(&sbi->meta_lock);
	ret = squfs_dir_load(dir->i_sb, dir->i_ino, &dc);
	if (ret == 0) {
		unsigned int pos = ctx->pos > 2 ? (unsigned int)(ctx->pos - 2) : 0;

		ret = squfs_readdir_walk(dc, &pos, squfs_readdir_emit, ctx);
		if (ret == 1) {
			ctx->pos = 2 + pos;
			ret = 0;
		} else if (ret == 0) {
			ctx->pos = 2 + (__u64)dc->nquanta * SQUFS_DIR_DATA_BYTES;
		}
	}
	mutex_unlock(&sbi->meta_lock);
	return ret;
}

static const struct file_operations squfs_dir_operations = {
	.llseek = generic_file_llseek,
	.read = generic_read_dir,
	.iterate_shared = squfs_readdir,
	.fsync = squfs_fsync,
};

/* ------------------------------------------------------------------ */
/* File data path: page cache over direct extents, WAL_TYPE_DATA write-*/
/* back transactions per dirty page, fsync = writeback + device flush. */
/* ------------------------------------------------------------------ */
static int squfs_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	struct super_block *sb = inode->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	__u64 pos = (__u64)folio->index << PAGE_SHIFT;
	__u64 size = i_size_read(inode);
	__u32 ext = SQUFS_EXT_NONE;
	__u32 extent_count = 0;
	void *kaddr;
	int ret = 0;

	mutex_lock(&sbi->meta_lock);
	{
		struct squfs_inode *rec = squfs_itab_get(sbi, inode->i_ino);

		if (!rec) {
			ret = -EIO;
		} else {
			extent_count = le32_to_cpu(rec->extent_count);
			if (pos / SQUFS_EXT_BYTES < extent_count)
				ext = le32_to_cpu(rec->extents[pos / SQUFS_EXT_BYTES]);
		}
	}
	mutex_unlock(&sbi->meta_lock);
	if (ret != 0)
		goto fail;

	pr_info("squfs_rw: DBG rf ino=%lu folio=%lx mapping=%lx host=%li idx=%lu nrpages=%lu size=%lld\n",
		inode->i_ino, (unsigned long)&folio->page, (unsigned long)folio->mapping,
		folio->mapping ? (long)folio->mapping->host->i_ino : -1L,
		folio->index, folio->mapping ? folio->mapping->nrpages : 0, size);
	kaddr = kmap_local_page(&folio->page);
	if (pos >= size) {
		memset(kaddr, 0, PAGE_SIZE); /* reads past EOF: zeros */
		goto out;
	}
	if (pos / SQUFS_EXT_BYTES >= extent_count) {
		ret = -EIO; /* size claims data the extent list does not cover */
		goto out;
	}
	if (ext == SQUFS_EXT_NONE) {
		memset(kaddr, 0, PAGE_SIZE); /* hole inside the extent list */
	} else {
		__u64 voff;

		if (ext >= sbi->extent_count) {
			ret = -EIO;
			goto out;
		}
		voff = sbi->data_offset + (__u64)ext * SQUFS_EXT_BYTES +
			pos % SQUFS_EXT_BYTES;
		if (squfs_read_range(sb, voff, kaddr, PAGE_SIZE) != 0) {
			ret = -EIO;
			goto out;
		}
	}
	if (pos + PAGE_SIZE > size)
		memset(kaddr + (unsigned int)(size - pos), 0,
		       PAGE_SIZE - (unsigned int)(size - pos));
out:
	kunmap_local(kaddr);
fail:
	if (ret == 0) {
		flush_dcache_page(&folio->page);
		folio_mark_uptodate(folio);
	}
	folio_unlock(folio);
	return ret;
}

/* Fill a not-uptodate cache page with what read_folio would produce, so a
 * partial write never leaves stale recycled-extent bytes around the written
 * range. Caller holds the page lock AND sbi->meta_lock (mutexes are not
 * recursive; write_begin calls this inside its own critical section). */
static int squfs_fill_page(struct inode *inode, struct page *page)
{
	struct super_block *sb = inode->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	__u64 pos = (__u64)page->index << PAGE_SHIFT;
	__u64 size = i_size_read(inode);
	__u32 ext = SQUFS_EXT_NONE;
	__u32 extent_count = 0;
	void *kaddr;
	int ret = 0;

	{
		struct squfs_inode *rec = squfs_itab_get(sbi, inode->i_ino);

		if (!rec) {
			ret = -EIO;
		} else {
			extent_count = le32_to_cpu(rec->extent_count);
			if (pos / SQUFS_EXT_BYTES < extent_count)
				ext = le32_to_cpu(rec->extents[pos / SQUFS_EXT_BYTES]);
		}
	}
	if (ret != 0)
		return ret;

	kaddr = kmap_local_page(page);
	if (pos >= size || ext == SQUFS_EXT_NONE ||
	    pos / SQUFS_EXT_BYTES >= extent_count) {
		memset(kaddr, 0, PAGE_SIZE);
	} else {
		__u64 voff = sbi->data_offset + (__u64)ext * SQUFS_EXT_BYTES +
			pos % SQUFS_EXT_BYTES;

		if (squfs_read_range(sb, voff, kaddr, PAGE_SIZE) != 0)
			ret = -EIO;
	}
	if (ret == 0 && pos + PAGE_SIZE > size)
		memset(kaddr + (unsigned int)(size - pos), 0,
		       PAGE_SIZE - (unsigned int)(size - pos));
	kunmap_local(kaddr);
	if (ret == 0) {
		flush_dcache_page(page);
		SetPageUptodate(page);
	}
	return ret;
}

static int squfs_write_begin(struct file *file, struct address_space *mapping,
			     loff_t pos, unsigned int len, struct page **pagep,
			     void **fsdata)
{
	struct inode *inode = mapping->host;
	struct super_block *sb = inode->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_inode *rec;
	struct page *page;
	__u64 end = pos + len;
	__u32 needed_idx;
	bool dirtied = false;
	int ret;

	page = grab_cache_page_write_begin(mapping, pos >> PAGE_SHIFT);
	if (!page)
		return -ENOMEM;
	pr_info("squfs_rw: DBG write_begin ino=%lu pos=%lld len=%u uptodate=%d\n",
		inode->i_ino, pos, len, PageUptodate(page));
	mutex_lock(&sbi->meta_lock);
	rec = squfs_itab_get(sbi, inode->i_ino);
	if (!rec || !S_ISREG(le32_to_cpu(rec->mode))) {
		mutex_unlock(&sbi->meta_lock);
		unlock_page(page);
		put_page(page);
		return -EINVAL;
	}
	/* cover [pos, end) with extents (append-only growth, rev1 style) */
	needed_idx = (__u32)((end - 1) / SQUFS_EXT_BYTES);
	if (needed_idx >= SQUFS_MAX_EXTENTS) {
		mutex_unlock(&sbi->meta_lock);
		unlock_page(page);
		put_page(page);
		return -ENOSPC;
	}
	while (le32_to_cpu(rec->extent_count) <= needed_idx) {
		__u32 ext;

		if (sbi->bm_used >= sbi->extent_count) {
			mutex_unlock(&sbi->meta_lock);
			unlock_page(page);
			put_page(page);
			return -ENOSPC;
		}
		ret = squfs_bm_alloc(sbi, &ext);
		if (ret != 0) {
			mutex_unlock(&sbi->meta_lock);
			unlock_page(page);
			put_page(page);
			return ret;
		}
		rec->extents[le32_to_cpu(rec->extent_count)] = cpu_to_le32(ext);
		rec->extent_count = cpu_to_le32(le32_to_cpu(rec->extent_count) + 1);
		dirtied = true;
	}
	if (end > i_size_read(inode)) {
		__u64 now = squfs_now();

		rec->size = cpu_to_le64(end);
		rec->mtime = cpu_to_le64(now);
		rec->ctime = cpu_to_le64(now);
		squfs_itab_mark_dirty(sbi, inode->i_ino);
		i_size_write(inode, end);
		inode->i_blocks = (__u64)le32_to_cpu(rec->extent_count) *
			(SQUFS_EXT_BYTES / 512);
		dirtied = true;
	}
	if (dirtied) {
		ret = squfs_commit(sb);
		if (ret != 0) {
			mutex_unlock(&sbi->meta_lock);
			unlock_page(page);
			put_page(page);
			return ret;
		}
	}
	if (!PageUptodate(page))
		ret = squfs_fill_page(inode, page);
	else
		ret = 0;
	mutex_unlock(&sbi->meta_lock);
	if (ret != 0) {
		unlock_page(page);
		put_page(page);
		return ret;
	}
	pr_info("squfs_rw: DBG write_begin done ino=%lu page=%lx uptodate=%d\n",
		inode->i_ino, (unsigned long)page, PageUptodate(page));
	*pagep = page;
	return 0;
}

static int squfs_write_end(struct file *file, struct address_space *mapping,
			   loff_t pos, unsigned int len, unsigned int copied,
			   struct page *page, void *fsdata)
{
	if (copied) {
		flush_dcache_page(page);
		set_page_dirty(page);
	}
	pr_info("squfs_rw: DBG we page=%lx mapping=%lx host=%li idx=%lu nrpages=%lu uptodate=%d dirty=%d copied=%u\n",
		(unsigned long)page, (unsigned long)page->mapping,
		page->mapping ? (long)page->mapping->host->i_ino : -1L,
		page->index, page->mapping ? page->mapping->nrpages : 0,
		PageUptodate(page), PageDirty(page), copied);
	unlock_page(page);
	put_page(page);
	return copied;
}

/*
 * Writeback: one dirty page becomes one WAL_TYPE_DATA transaction for its
 * 64K extent (single-quantum valid_mask). The extent image is refreshed,
 * the page merged and the transaction written under ONE meta_lock critical
 * section, so concurrent writeback of pages in the same extent serializes
 * and never loses an update. Pages whose extent the current inode no longer
 * owns (truncated away) are skipped — the truncate that freed the extent
 * committed before this writeback could start.
 */
static int squfs_writepage(struct page *page, struct writeback_control *wbc)
{
	struct inode *inode = page->mapping->host;
	struct super_block *sb = inode->i_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	__u64 pos = (__u64)page->index << PAGE_SHIFT;
	__u32 ext_idx = (__u32)(pos / SQUFS_EXT_BYTES);
	__u32 q_in_ext = (__u32)((pos % SQUFS_EXT_BYTES) / SQUFS_Q_BYTES);
	__u32 ext = SQUFS_EXT_NONE;
	u8 *extent;
	void *kaddr;
	int ret = 0;

	extent = kvmalloc(SQUFS_EXT_BYTES, GFP_NOFS);
	if (!extent)
		return -ENOMEM;

	pr_info("squfs_rw: DBG writepage ino=%lu idx=%lu\n", inode->i_ino, page->index);
	mutex_lock(&sbi->meta_lock);
	{
		struct squfs_inode *rec = squfs_itab_get(sbi, inode->i_ino);

		if (rec && ext_idx < le32_to_cpu(rec->extent_count))
			ext = le32_to_cpu(rec->extents[ext_idx]);
	}
	if (ext == SQUFS_EXT_NONE) {
		mutex_unlock(&sbi->meta_lock);
		kvfree(extent);
		/* truncated away or hole: discard silently */
		set_page_writeback(page);
		unlock_page(page);
		end_page_writeback(page);
		return 0;
	}
	if (squfs_read_range(sb, sbi->data_offset + (__u64)ext * SQUFS_EXT_BYTES,
			     extent, SQUFS_EXT_BYTES) != 0)
		ret = -EIO;
	if (ret == 0) {
		kaddr = kmap_local_page(page);
		memcpy(extent + (__u64)q_in_ext * SQUFS_Q_BYTES + pos % SQUFS_Q_BYTES,
		       kaddr, PAGE_SIZE);
		kunmap_local(kaddr);
		ret = squfs_wal_write_extent(sb,
				sbi->data_offset + (__u64)ext * SQUFS_EXT_BYTES,
				extent, 1u << q_in_ext);
	}
	mutex_unlock(&sbi->meta_lock);
	kvfree(extent);

	set_page_writeback(page);
	unlock_page(page);
	end_page_writeback(page);
	if (ret != 0) {
		SetPageError(page);
		mapping_set_error(page->mapping, ret);
	}
	return ret;
}

static bool squfs_dirty_folio(struct address_space *mapping, struct folio *folio)
{
	return __set_page_dirty_nobuffers(&folio->page) == 0;
}

static const struct address_space_operations squfs_address_operations = {
	.read_folio = squfs_read_folio,
	.write_begin = squfs_write_begin,
	.write_end = squfs_write_end,
	.writepage = squfs_writepage,
	.dirty_folio = squfs_dirty_folio,
};

static int squfs_fsync(struct file *file, loff_t start, loff_t end,
		       int datasync)
{
	struct inode *inode = file_inode(file);
	struct super_block *sb = inode->i_sb;
	int ret;

	/* data: write back dirty pages (each is a complete WAL txn) */
	ret = file_write_and_wait_range(file, start, end);
	if (ret)
		return ret;
	/* metadata: every namespace op committed synchronously already */
	return squfs_dev_flush(sb);
}

static const struct file_operations squfs_file_operations = {
	.llseek = generic_file_llseek,
	.read_iter = generic_file_read_iter,
	.write_iter = generic_file_write_iter,
	.mmap = generic_file_mmap,
	.fsync = squfs_fsync,
};

/* ------------------------------------------------------------------ */
/* statfs / super operations                                           */
/* ------------------------------------------------------------------ */
static int squfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct squfs_sb_info *sbi = sb->s_fs_info;
	__u64 free_ext = sbi->extent_count - sbi->bm_used;

	buf->f_type = SQUFS_VFS_MAGIC;
	buf->f_bsize = SQUFS_EXT_BYTES;
	buf->f_frsize = SQUFS_EXT_BYTES;
	buf->f_blocks = sbi->extent_count;
	buf->f_bfree = free_ext;
	buf->f_bavail = free_ext;
	buf->f_files = sbi->inode_count;
	buf->f_ffree = sbi->inode_count - sbi->inode_used;
	buf->f_namelen = SQUFS_MAX_NAME;
	return 0;
}

static int squfs_show_options(struct seq_file *m, struct dentry *root)
{
	struct squfs_sb_info *sbi = root->d_sb->s_fs_info;

	seq_puts(m, sb_rdonly(root->d_sb) ? ",ro" : ",rw");
	if (sbi->degraded)
		seq_puts(m, ",degraded");
	return 0;
}

static void squfs_evict_inode(struct inode *inode)
{
	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
}

static void squfs_put_super(struct super_block *sb)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	struct squfs_dirc *dc, *tmp;

	if (!sbi)
		return;
	list_for_each_entry_safe(dc, tmp, &sbi->dirs, list) {
		list_del(&dc->list);
		kvfree(dc->img);
		kfree(dc->dirty);
		kfree(dc->unwritten);
		kfree(dc);
	}
	if (sbi->tfm)
		crypto_free_shash(sbi->tfm);
	kvfree(sbi->bm_bits);
	kfree(sbi->bm_dirty);
	kvfree(sbi->itable);
	kfree(sbi->itab_dirty);
	kfree(sbi);
	sb->s_fs_info = NULL;
}

static const struct super_operations squfs_super_operations = {
	.alloc_inode = squfs_alloc_inode,
	.destroy_inode = squfs_destroy_inode,
	.evict_inode = squfs_evict_inode,
	.statfs = squfs_statfs,
	.put_super = squfs_put_super,
	.show_options = squfs_show_options,
};

/* ------------------------------------------------------------------ */
/* Mount: superblock pair with backup fallback, WAL replay (writable   */
/* mounts), metadata load, eager root validation.                      */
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

static int squfs_load_bitmap(struct super_block *sb)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	u8 *img;
	__u32 q;
	int ret = 0;

	img = kmalloc(SQUFS_Q_BYTES, GFP_NOFS);
	if (!img)
		return -ENOMEM;
	for (q = 0; q < sbi->bitmap_quanta; q++) {
		__u64 off = sbi->bitmap_base + (__u64)q * SQUFS_Q_BYTES;
		__u64 base = (__u64)q * SQUFS_BM_CAPACITY;
		u8 h[32];
		__u64 e;

		if (squfs_read_quantum(sb, off, img) != 0) {
			ret = -EIO;
			break;
		}
		if (memcmp(img, "QNXBM01", 8) != 0 ||
		    le32_to_cpu(*(__le32 *)(img + 8)) != 1 ||
		    le32_to_cpu(*(__le32 *)(img + 12)) != q ||
		    le64_to_cpu(*(__u64 *)(img + 16)) != base ||
		    le32_to_cpu(*(__le32 *)(img + 24)) != SQUFS_BM_CAPACITY) {
			ret = -EIO;
			break;
		}
		if (squfs_hash_quantum(sbi->tfm, img, 32, h) != 0 ||
		    memcmp(h, img + 32, 32) != 0) {
			ret = -EIO;
			break;
		}
		memcpy(sbi->bm_bits + (__u64)q * SQUFS_BM_BITS_BYTES,
		       img + SQUFS_BM_HEADER, SQUFS_BM_BITS_BYTES);
		for (e = base; e < base + SQUFS_BM_CAPACITY && e < sbi->extent_count; e++)
			if (squfs_bm_test(sbi, e))
				sbi->bm_used++;
	}
	kfree(img);
	return ret;
}

static int squfs_load_itable(struct super_block *sb)
{
	struct squfs_sb_info *sbi = sb->s_fs_info;
	u8 *img;
	__u32 q, s;
	int ret = 0;

	img = kmalloc(SQUFS_Q_BYTES, GFP_NOFS);
	if (!img)
		return -ENOMEM;
	for (q = 0; q < sbi->inode_quanta; q++) {
		__u64 off = sbi->inode_base + (__u64)q * SQUFS_Q_BYTES;

		if (squfs_read_quantum(sb, off, img) != 0) {
			ret = -EIO;
			break;
		}
		for (s = 0; s < SQUFS_INODES_PER_Q; s++) {
			struct squfs_inode rec;

			memcpy(&rec, img + s * SQUFS_INODE_BYTES, sizeof(rec));
			if (squfs_validate_inode_rec(sbi->tfm, &rec) != 0) {
				ret = -EIO;
				break;
			}
			sbi->itable[(__u64)q * SQUFS_INODES_PER_Q + s] = rec;
			if (s != 0 && rec.state && ((__u64)q * SQUFS_INODES_PER_Q + s) < sbi->inode_count)
				sbi->inode_used++;
		}
		if (ret != 0)
			break;
	}
	kfree(img);
	return ret;
}

static int squfs_fill_super(struct super_block *sb, void *data, int silent)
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
	mutex_init(&sbi->meta_lock);
	INIT_LIST_HEAD(&sbi->dirs);
	sbi->wal_next_seq = 1;

	if (!sb_set_blocksize(sb, 4096)) {
		kfree(sbi);
		sb->s_fs_info = NULL;
		return -EINVAL;
	}

	tfm = crypto_alloc_shash("streebog256", 0, 0);
	if (IS_ERR(tfm)) {
		pr_err("squfs_rw: streebog256 crypto unavailable (streebog_generic loaded?)\n");
		kfree(sbi);
		sb->s_fs_info = NULL;
		return -EIO;
	}
	sbi->tfm = tfm;

	/* KAT on the raw kernel output: it must equal the canonical RFC 6986
	 * digest of the empty message; on-disk comparisons go through
	 * squfs_hash (reversed into the squfs::streebog256 representation).
	 */
	if (squfs_hash_raw(tfm, squfs_streebog256_empty, 0, kat) != 0 ||
	    memcmp(kat, squfs_streebog256_empty, 32) != 0) {
		pr_err("squfs_rw: streebog256 KAT mismatch (need RFC 6986 byte order)\n");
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

	file_bytes = i_size_read(sb->s_bdev->bd_inode);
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
			pr_err("squfs_rw: no valid superblock (primary=%d backup=%d)\n",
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
	sbi->bitmap_quanta = le32_to_cpu(disk->meta.bitmap_quanta);
	sbi->bitmap_base = SQUFS_META_OFF;
	sbi->inode_base = SQUFS_META_OFF +
		(__u64)sbi->bitmap_quanta * SQUFS_Q_BYTES;
	sbi->wal_next_seq = le32_to_cpu(disk->seq);
	if (sbi->wal_next_seq < 1)
		sbi->wal_next_seq = 1;
	strscpy(sbi->label, disk->label, sizeof(sbi->label));
	kfree(disk);

	sbi->bm_bits = kvmalloc((__u64)sbi->bitmap_quanta * SQUFS_BM_BITS_BYTES,
				GFP_KERNEL);
	sbi->bm_dirty = kcalloc(sbi->bitmap_quanta, 1, GFP_KERNEL);
	sbi->itable = kvmalloc((__u64)sbi->inode_quanta * SQUFS_INODES_PER_Q *
			       sizeof(struct squfs_inode), GFP_KERNEL);
	sbi->itab_dirty = kcalloc(sbi->inode_quanta, 1, GFP_KERNEL);
	if (!sbi->bm_bits || !sbi->bm_dirty || !sbi->itable || !sbi->itab_dirty) {
		ret = -ENOMEM;
		goto fail;
	}

	sb->s_magic = SQUFS_VFS_MAGIC;
	sb->s_maxbytes = SQUFS_MAX_FILE_BYTES;
	sb->s_time_gran = 1;
	sb->s_op = &squfs_super_operations;

	/* Backup-superblock fallback mounts DEGRADED READ-ONLY: the journal
	 * is not trusted when the primary superblock is unavailable, every
	 * mutating path refuses with -EROFS. */
	if (sbi->used_backup)
		sbi->degraded = 1;
	if (sbi->degraded || (sb->s_flags & SB_RDONLY))
		sb->s_flags |= SB_RDONLY;

	if (!sb_rdonly(sb)) {
		ret = squfs_wal_replay(sb);
		if (ret != 0) {
			pr_err("squfs_rw: WAL replay failed (%d)\n", ret);
			goto fail;
		}
	}

	ret = squfs_load_bitmap(sb);
	if (ret != 0) {
		pr_err("squfs_rw: bitmap load/validation failed (%d)\n", ret);
		goto fail;
	}
	ret = squfs_load_itable(sb);
	if (ret != 0) {
		pr_err("squfs_rw: inode table validation failed (%d)\n", ret);
		goto fail;
	}

	/* eager root validation (squfs::Fs::mount) */
	{
		struct squfs_inode *rrec = squfs_itab_get(sbi, SQUFS_ROOT_INO);
		struct squfs_dirc *rdc;

		if (!rrec || le32_to_cpu(rrec->state) != 1 ||
		    !S_ISDIR(le32_to_cpu(rrec->mode)) ||
		    le32_to_cpu(rrec->extent_count) == 0 ||
		    le32_to_cpu(rrec->extents[0]) >= sbi->extent_count ||
		    !squfs_bm_test(sbi, le32_to_cpu(rrec->extents[0]))) {
			ret = -EIO;
			pr_err("squfs_rw: root inode invalid\n");
			goto fail;
		}
		ret = squfs_dir_load(sb, SQUFS_ROOT_INO, &rdc);
		if (ret != 0) {
			pr_err("squfs_rw: root directory quanta invalid (%d)\n", ret);
			goto fail;
		}
	}

	root = squfs_iget(sb, SQUFS_ROOT_INO);
	if (IS_ERR(root)) {
		ret = PTR_ERR(root);
		pr_err("squfs_rw: root inode unavailable (%d)\n", ret);
		goto fail;
	}
	sb->s_root = d_make_root(root);
	if (!sb->s_root) {
		ret = -ENOMEM;
		goto fail;
	}

	pr_info("squfs_rw: mounted label=\"%s\" %llu extents, %u inodes (%u used), %s superblock%s\n",
		sbi->label, sbi->extent_count, sbi->inode_count,
		sbi->inode_used, sbi->used_backup ? "backup" : "primary",
		sbi->degraded ? " (DEGRADED READ-ONLY)" : "");
	return 0;

fail:
	squfs_put_super(sb);
	return ret;
}

static struct dentry *squfs_mount(struct file_system_type *fs_type, int flags,
				  const char *dev_name, void *data)
{
	return mount_bdev(fs_type, flags, dev_name, data, squfs_fill_super);
}

static struct file_system_type squfs_fs_type = {
	.owner = THIS_MODULE,
	.name = "squfs_rw",
	.mount = squfs_mount,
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
	squfs_inode_cachep = kmem_cache_create("squfs_rw_inode_info",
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
	pr_info("squfs_rw: SQUFS01-rev1 read-write VFS registered\n");
	return 0;
}

static void __exit squfs_exit(void)
{
	unregister_filesystem(&squfs_fs_type);
	kmem_cache_destroy(squfs_inode_cachep);
	pr_info("squfs_rw: unregistered\n");
}

module_init(squfs_init);
module_exit(squfs_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("QNEX SQUFS program");
MODULE_ALIAS_FS("squfs_rw");
MODULE_DESCRIPTION("Read-write VFS for SQUFS01 metadata-revision-1 volumes (8K quantum / 64K extent, WAL)");
