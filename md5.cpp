#include "md5.h"
#include <iomanip>
#include <assert.h>
#include <vector>
#include <cstring>

using namespace std;

/**
 * StringProcess: 将单个输入字符串转换成MD5计算所需的消息数组
 */
Byte *StringProcess(const string& input, int *n_byte)
{
	Byte *blocks = (Byte *)input.c_str();
	int length = input.length();

	int bitLength = length * 8;

	int paddingBits = bitLength % 512;
	if (paddingBits > 448)
		paddingBits = 512 - (paddingBits - 448);
	else if (paddingBits < 448)
		paddingBits = 448 - paddingBits;
	else if (paddingBits == 448)
		paddingBits = 512;

	int paddingBytes = paddingBits / 8;
	int paddedLength = length + paddingBytes + 8;
	Byte *paddedMessage = new Byte[paddedLength];

	memcpy(paddedMessage, blocks, length);
	paddedMessage[length] = 0x80;
	memset(paddedMessage + length + 1, 0, paddingBytes - 1);

	for (int i = 0; i < 8; ++i)
		paddedMessage[length + paddingBytes + i] = ((uint64_t)length * 8 >> (i * 8)) & 0xFF;

	*n_byte = paddedLength;
	return paddedMessage;
}


void MD5Hash(const string& input, bit32 *state)
{
	int len = input.length();
	const char *str = input.c_str();

	state[0] = 0x67452301;
	state[1] = 0xefcdab89;
	state[2] = 0x98badcfe;
	state[3] = 0x10325476;

	// 单块路径（密码长度 ≤ 55）：栈上分配
	if (len <= 55) {
		Byte buf[64];
		memcpy(buf, str, len);
		buf[len] = 0x80;
		int padBits = (len * 8) % 512;
		int padBytes = ((448 - padBits + 512) % 512) / 8;
		if (padBytes == 0) padBytes = 64;
		memset(buf + len + 1, 0, padBytes - 1);
		uint64_t bitLen = (uint64_t)len * 8;
		for (int k = 0; k < 8; k++)
			buf[len + padBytes + k] = (bitLen >> (k * 8)) & 0xFF;

		bit32 x[16];
		uint32_t *pw = (uint32_t*)buf;
		for (int j = 0; j < 16; j++)
			x[j] = pw[j];

		bit32 a = state[0], b = state[1], c = state[2], d = state[3];

		FF(a, b, c, d, x[0], s11, 0xd76aa478);
		FF(d, a, b, c, x[1], s12, 0xe8c7b756);
		FF(c, d, a, b, x[2], s13, 0x242070db);
		FF(b, c, d, a, x[3], s14, 0xc1bdceee);
		FF(a, b, c, d, x[4], s11, 0xf57c0faf);
		FF(d, a, b, c, x[5], s12, 0x4787c62a);
		FF(c, d, a, b, x[6], s13, 0xa8304613);
		FF(b, c, d, a, x[7], s14, 0xfd469501);
		FF(a, b, c, d, x[8], s11, 0x698098d8);
		FF(d, a, b, c, x[9], s12, 0x8b44f7af);
		FF(c, d, a, b, x[10], s13, 0xffff5bb1);
		FF(b, c, d, a, x[11], s14, 0x895cd7be);
		FF(a, b, c, d, x[12], s11, 0x6b901122);
		FF(d, a, b, c, x[13], s12, 0xfd987193);
		FF(c, d, a, b, x[14], s13, 0xa679438e);
		FF(b, c, d, a, x[15], s14, 0x49b40821);

		GG(a, b, c, d, x[1], s21, 0xf61e2562);
		GG(d, a, b, c, x[6], s22, 0xc040b340);
		GG(c, d, a, b, x[11], s23, 0x265e5a51);
		GG(b, c, d, a, x[0], s24, 0xe9b6c7aa);
		GG(a, b, c, d, x[5], s21, 0xd62f105d);
		GG(d, a, b, c, x[10], s22, 0x2441453);
		GG(c, d, a, b, x[15], s23, 0xd8a1e681);
		GG(b, c, d, a, x[4], s24, 0xe7d3fbc8);
		GG(a, b, c, d, x[9], s21, 0x21e1cde6);
		GG(d, a, b, c, x[14], s22, 0xc33707d6);
		GG(c, d, a, b, x[3], s23, 0xf4d50d87);
		GG(b, c, d, a, x[8], s24, 0x455a14ed);
		GG(a, b, c, d, x[13], s21, 0xa9e3e905);
		GG(d, a, b, c, x[2], s22, 0xfcefa3f8);
		GG(c, d, a, b, x[7], s23, 0x676f02d9);
		GG(b, c, d, a, x[12], s24, 0x8d2a4c8a);

		HH(a, b, c, d, x[5], s31, 0xfffa3942);
		HH(d, a, b, c, x[8], s32, 0x8771f681);
		HH(c, d, a, b, x[11], s33, 0x6d9d6122);
		HH(b, c, d, a, x[14], s34, 0xfde5380c);
		HH(a, b, c, d, x[1], s31, 0xa4beea44);
		HH(d, a, b, c, x[4], s32, 0x4bdecfa9);
		HH(c, d, a, b, x[7], s33, 0xf6bb4b60);
		HH(b, c, d, a, x[10], s34, 0xbebfbc70);
		HH(a, b, c, d, x[13], s31, 0x289b7ec6);
		HH(d, a, b, c, x[0], s32, 0xeaa127fa);
		HH(c, d, a, b, x[3], s33, 0xd4ef3085);
		HH(b, c, d, a, x[6], s34, 0x4881d05);
		HH(a, b, c, d, x[9], s31, 0xd9d4d039);
		HH(d, a, b, c, x[12], s32, 0xe6db99e5);
		HH(c, d, a, b, x[15], s33, 0x1fa27cf8);
		HH(b, c, d, a, x[2], s34, 0xc4ac5665);

		II(a, b, c, d, x[0], s41, 0xf4292244);
		II(d, a, b, c, x[7], s42, 0x432aff97);
		II(c, d, a, b, x[14], s43, 0xab9423a7);
		II(b, c, d, a, x[5], s44, 0xfc93a039);
		II(a, b, c, d, x[12], s41, 0x655b59c3);
		II(d, a, b, c, x[3], s42, 0x8f0ccc92);
		II(c, d, a, b, x[10], s43, 0xffeff47d);
		II(b, c, d, a, x[1], s44, 0x85845dd1);
		II(a, b, c, d, x[8], s41, 0x6fa87e4f);
		II(d, a, b, c, x[15], s42, 0xfe2ce6e0);
		II(c, d, a, b, x[6], s43, 0xa3014314);
		II(b, c, d, a, x[13], s44, 0x4e0811a1);
		II(a, b, c, d, x[4], s41, 0xf7537e82);
		II(d, a, b, c, x[11], s42, 0xbd3af235);
		II(c, d, a, b, x[2], s43, 0x2ad7d2bb);
		II(b, c, d, a, x[9], s44, 0xeb86d391);

		state[0] += a;
		state[1] += b;
		state[2] += c;
		state[3] += d;
	} else {
		// 多块路径（密码长度 > 55）：回退到堆分配
		Byte *paddedMessage;
		int n_byte;
		paddedMessage = StringProcess(input, &n_byte);

		for (int i = 0; i < n_byte / 64; i++) {
			bit32 x[16];
			for (int i1 = 0; i1 < 16; ++i1) {
				x[i1] = (paddedMessage[4 * i1 + i * 64]) |
						(paddedMessage[4 * i1 + 1 + i * 64] << 8) |
						(paddedMessage[4 * i1 + 2 + i * 64] << 16) |
						(paddedMessage[4 * i1 + 3 + i * 64] << 24);
			}

			bit32 a = state[0], b = state[1], c = state[2], d = state[3];

			FF(a, b, c, d, x[0], s11, 0xd76aa478);
			FF(d, a, b, c, x[1], s12, 0xe8c7b756);
			FF(c, d, a, b, x[2], s13, 0x242070db);
			FF(b, c, d, a, x[3], s14, 0xc1bdceee);
			FF(a, b, c, d, x[4], s11, 0xf57c0faf);
			FF(d, a, b, c, x[5], s12, 0x4787c62a);
			FF(c, d, a, b, x[6], s13, 0xa8304613);
			FF(b, c, d, a, x[7], s14, 0xfd469501);
			FF(a, b, c, d, x[8], s11, 0x698098d8);
			FF(d, a, b, c, x[9], s12, 0x8b44f7af);
			FF(c, d, a, b, x[10], s13, 0xffff5bb1);
			FF(b, c, d, a, x[11], s14, 0x895cd7be);
			FF(a, b, c, d, x[12], s11, 0x6b901122);
			FF(d, a, b, c, x[13], s12, 0xfd987193);
			FF(c, d, a, b, x[14], s13, 0xa679438e);
			FF(b, c, d, a, x[15], s14, 0x49b40821);

			GG(a, b, c, d, x[1], s21, 0xf61e2562);
			GG(d, a, b, c, x[6], s22, 0xc040b340);
			GG(c, d, a, b, x[11], s23, 0x265e5a51);
			GG(b, c, d, a, x[0], s24, 0xe9b6c7aa);
			GG(a, b, c, d, x[5], s21, 0xd62f105d);
			GG(d, a, b, c, x[10], s22, 0x2441453);
			GG(c, d, a, b, x[15], s23, 0xd8a1e681);
			GG(b, c, d, a, x[4], s24, 0xe7d3fbc8);
			GG(a, b, c, d, x[9], s21, 0x21e1cde6);
			GG(d, a, b, c, x[14], s22, 0xc33707d6);
			GG(c, d, a, b, x[3], s23, 0xf4d50d87);
			GG(b, c, d, a, x[8], s24, 0x455a14ed);
			GG(a, b, c, d, x[13], s21, 0xa9e3e905);
			GG(d, a, b, c, x[2], s22, 0xfcefa3f8);
			GG(c, d, a, b, x[7], s23, 0x676f02d9);
			GG(b, c, d, a, x[12], s24, 0x8d2a4c8a);

			HH(a, b, c, d, x[5], s31, 0xfffa3942);
			HH(d, a, b, c, x[8], s32, 0x8771f681);
			HH(c, d, a, b, x[11], s33, 0x6d9d6122);
			HH(b, c, d, a, x[14], s34, 0xfde5380c);
			HH(a, b, c, d, x[1], s31, 0xa4beea44);
			HH(d, a, b, c, x[4], s32, 0x4bdecfa9);
			HH(c, d, a, b, x[7], s33, 0xf6bb4b60);
			HH(b, c, d, a, x[10], s34, 0xbebfbc70);
			HH(a, b, c, d, x[13], s31, 0x289b7ec6);
			HH(d, a, b, c, x[0], s32, 0xeaa127fa);
			HH(c, d, a, b, x[3], s33, 0xd4ef3085);
			HH(b, c, d, a, x[6], s34, 0x4881d05);
			HH(a, b, c, d, x[9], s31, 0xd9d4d039);
			HH(d, a, b, c, x[12], s32, 0xe6db99e5);
			HH(c, d, a, b, x[15], s33, 0x1fa27cf8);
			HH(b, c, d, a, x[2], s34, 0xc4ac5665);

			II(a, b, c, d, x[0], s41, 0xf4292244);
			II(d, a, b, c, x[7], s42, 0x432aff97);
			II(c, d, a, b, x[14], s43, 0xab9423a7);
			II(b, c, d, a, x[5], s44, 0xfc93a039);
			II(a, b, c, d, x[12], s41, 0x655b59c3);
			II(d, a, b, c, x[3], s42, 0x8f0ccc92);
			II(c, d, a, b, x[10], s43, 0xffeff47d);
			II(b, c, d, a, x[1], s44, 0x85845dd1);
			II(a, b, c, d, x[8], s41, 0x6fa87e4f);
			II(d, a, b, c, x[15], s42, 0xfe2ce6e0);
			II(c, d, a, b, x[6], s43, 0xa3014314);
			II(b, c, d, a, x[13], s44, 0x4e0811a1);
			II(a, b, c, d, x[4], s41, 0xf7537e82);
			II(d, a, b, c, x[11], s42, 0xbd3af235);
			II(c, d, a, b, x[2], s43, 0x2ad7d2bb);
			II(b, c, d, a, x[9], s44, 0xeb86d391);

			state[0] += a;
			state[1] += b;
			state[2] += c;
			state[3] += d;
		}
		delete[] paddedMessage;
	}

	for (int i = 0; i < 4; i++) {
		uint32_t value = state[i];
		state[i] = ((value & 0xff) << 24) |
				   ((value & 0xff00) << 8) |
				   ((value & 0xff0000) >> 8) |
				   ((value & 0xff000000) >> 24);
	}
}


// ==================== NEON SIMD ====================
#if defined(__ARM_NEON) || defined(__aarch64__)

void MD5Hash_NEON_4(const string* inputs, int count, bit32 states[4][4])
{
	alignas(16) Byte buf[4][64];
	uint32_t *pw[4];

	for (int i = 0; i < count; i++) {
		int len = inputs[i].length();
		if (len > 55) {
			for (int j = 0; j < count; j++)
				MD5Hash(inputs[j], states[j]);
			return;
		}
		Byte *b = buf[i];
		memcpy(b, inputs[i].c_str(), len);
		b[len] = 0x80;
		int padBits = (len * 8) % 512;
		padBits = (448 - padBits + 512) % 512;
		if (padBits == 0) padBits = 512;
		int padBytes = padBits / 8;
		memset(b + len + 1, 0, padBytes - 1);
		uint64_t bitLen = (uint64_t)len * 8;
		for (int k = 0; k < 8; k++)
			b[len + padBytes + k] = (bitLen >> (k * 8)) & 0xFF;
		pw[i] = (uint32_t*)b;
	}

	for (int i = count; i < 4; i++)
		pw[i] = pw[0];

	uint32x4_t a = vdupq_n_u32(0x67452301);
	uint32x4_t b = vdupq_n_u32(0xefcdab89);
	uint32x4_t c = vdupq_n_u32(0x98badcfe);
	uint32x4_t d = vdupq_n_u32(0x10325476);

	uint32x4_t x[16];
	uint32_t *p0 = pw[0], *p1 = pw[1], *p2 = pw[2], *p3 = pw[3];
	for (int j = 0; j < 16; j++) {
		uint32x4_t v = vld1q_dup_u32(&p0[j]);
		v = vsetq_lane_u32(p1[j], v, 1);
		v = vsetq_lane_u32(p2[j], v, 2);
		v = vsetq_lane_u32(p3[j], v, 3);
		x[j] = v;
	}

	uint32x4_t aa = a, bb = b, cc = c, dd = d;

	FF_VEC(a, b, c, d, x[0], s11, 0xd76aa478);
	FF_VEC(d, a, b, c, x[1], s12, 0xe8c7b756);
	FF_VEC(c, d, a, b, x[2], s13, 0x242070db);
	FF_VEC(b, c, d, a, x[3], s14, 0xc1bdceee);
	FF_VEC(a, b, c, d, x[4], s11, 0xf57c0faf);
	FF_VEC(d, a, b, c, x[5], s12, 0x4787c62a);
	FF_VEC(c, d, a, b, x[6], s13, 0xa8304613);
	FF_VEC(b, c, d, a, x[7], s14, 0xfd469501);
	FF_VEC(a, b, c, d, x[8], s11, 0x698098d8);
	FF_VEC(d, a, b, c, x[9], s12, 0x8b44f7af);
	FF_VEC(c, d, a, b, x[10], s13, 0xffff5bb1);
	FF_VEC(b, c, d, a, x[11], s14, 0x895cd7be);
	FF_VEC(a, b, c, d, x[12], s11, 0x6b901122);
	FF_VEC(d, a, b, c, x[13], s12, 0xfd987193);
	FF_VEC(c, d, a, b, x[14], s13, 0xa679438e);
	FF_VEC(b, c, d, a, x[15], s14, 0x49b40821);

	GG_VEC(a, b, c, d, x[1], s21, 0xf61e2562);
	GG_VEC(d, a, b, c, x[6], s22, 0xc040b340);
	GG_VEC(c, d, a, b, x[11], s23, 0x265e5a51);
	GG_VEC(b, c, d, a, x[0], s24, 0xe9b6c7aa);
	GG_VEC(a, b, c, d, x[5], s21, 0xd62f105d);
	GG_VEC(d, a, b, c, x[10], s22, 0x2441453);
	GG_VEC(c, d, a, b, x[15], s23, 0xd8a1e681);
	GG_VEC(b, c, d, a, x[4], s24, 0xe7d3fbc8);
	GG_VEC(a, b, c, d, x[9], s21, 0x21e1cde6);
	GG_VEC(d, a, b, c, x[14], s22, 0xc33707d6);
	GG_VEC(c, d, a, b, x[3], s23, 0xf4d50d87);
	GG_VEC(b, c, d, a, x[8], s24, 0x455a14ed);
	GG_VEC(a, b, c, d, x[13], s21, 0xa9e3e905);
	GG_VEC(d, a, b, c, x[2], s22, 0xfcefa3f8);
	GG_VEC(c, d, a, b, x[7], s23, 0x676f02d9);
	GG_VEC(b, c, d, a, x[12], s24, 0x8d2a4c8a);

	HH_VEC(a, b, c, d, x[5], s31, 0xfffa3942);
	HH_VEC(d, a, b, c, x[8], s32, 0x8771f681);
	HH_VEC(c, d, a, b, x[11], s33, 0x6d9d6122);
	HH_VEC(b, c, d, a, x[14], s34, 0xfde5380c);
	HH_VEC(a, b, c, d, x[1], s31, 0xa4beea44);
	HH_VEC(d, a, b, c, x[4], s32, 0x4bdecfa9);
	HH_VEC(c, d, a, b, x[7], s33, 0xf6bb4b60);
	HH_VEC(b, c, d, a, x[10], s34, 0xbebfbc70);
	HH_VEC(a, b, c, d, x[13], s31, 0x289b7ec6);
	HH_VEC(d, a, b, c, x[0], s32, 0xeaa127fa);
	HH_VEC(c, d, a, b, x[3], s33, 0xd4ef3085);
	HH_VEC(b, c, d, a, x[6], s34, 0x4881d05);
	HH_VEC(a, b, c, d, x[9], s31, 0xd9d4d039);
	HH_VEC(d, a, b, c, x[12], s32, 0xe6db99e5);
	HH_VEC(c, d, a, b, x[15], s33, 0x1fa27cf8);
	HH_VEC(b, c, d, a, x[2], s34, 0xc4ac5665);

	II_VEC(a, b, c, d, x[0], s41, 0xf4292244);
	II_VEC(d, a, b, c, x[7], s42, 0x432aff97);
	II_VEC(c, d, a, b, x[14], s43, 0xab9423a7);
	II_VEC(b, c, d, a, x[5], s44, 0xfc93a039);
	II_VEC(a, b, c, d, x[12], s41, 0x655b59c3);
	II_VEC(d, a, b, c, x[3], s42, 0x8f0ccc92);
	II_VEC(c, d, a, b, x[10], s43, 0xffeff47d);
	II_VEC(b, c, d, a, x[1], s44, 0x85845dd1);
	II_VEC(a, b, c, d, x[8], s41, 0x6fa87e4f);
	II_VEC(d, a, b, c, x[15], s42, 0xfe2ce6e0);
	II_VEC(c, d, a, b, x[6], s43, 0xa3014314);
	II_VEC(b, c, d, a, x[13], s44, 0x4e0811a1);
	II_VEC(a, b, c, d, x[4], s41, 0xf7537e82);
	II_VEC(d, a, b, c, x[11], s42, 0xbd3af235);
	II_VEC(c, d, a, b, x[2], s43, 0x2ad7d2bb);
	II_VEC(b, c, d, a, x[9], s44, 0xeb86d391);

	a = vaddq_u32(a, aa);
	b = vaddq_u32(b, bb);
	c = vaddq_u32(c, cc);
	d = vaddq_u32(d, dd);

	uint32_t a_vals[4], b_vals[4], c_vals[4], d_vals[4];
	vst1q_u32(a_vals, a);
	vst1q_u32(b_vals, b);
	vst1q_u32(c_vals, c);
	vst1q_u32(d_vals, d);

	for (int i = 0; i < count; i++) {
		uint32_t s0 = a_vals[i], s1 = b_vals[i], s2 = c_vals[i], s3 = d_vals[i];
		states[i][0] = ((s0 & 0xff) << 24) | ((s0 & 0xff00) << 8) | ((s0 & 0xff0000) >> 8) | ((s0 & 0xff000000) >> 24);
		states[i][1] = ((s1 & 0xff) << 24) | ((s1 & 0xff00) << 8) | ((s1 & 0xff0000) >> 8) | ((s1 & 0xff000000) >> 24);
		states[i][2] = ((s2 & 0xff) << 24) | ((s2 & 0xff00) << 8) | ((s2 & 0xff0000) >> 8) | ((s2 & 0xff000000) >> 24);
		states[i][3] = ((s3 & 0xff) << 24) | ((s3 & 0xff00) << 8) | ((s3 & 0xff0000) >> 8) | ((s3 & 0xff000000) >> 24);
	}
}


// 实验报告中的 MD5HashBatch 函数（与 report 版本一致）
void MD5HashBatch(const vector<string>& inputs, vector<bit32*>& states) {
    constexpr size_t SIMD_WIDTH = 4;
    states.resize(inputs.size());

    for(size_t base = 0; base < inputs.size(); base += SIMD_WIDTH) {
        size_t remaining = min(SIMD_WIDTH, inputs.size() - base);

        // 为当前批次分配状态
        for(size_t i = 0; i < remaining; i++) {
            states[base + i] = new bit32[4];
            states[base + i][0] = 0x67452301;
            states[base + i][1] = 0xefcdab89;
            states[base + i][2] = 0x98badcfe;
            states[base + i][3] = 0x10325476;
        }

        // 预处理消息（先用 StringProcess 做填充）
        vector<Byte*> paddedMessages(SIMD_WIDTH);
        vector<int> messageLengths(SIMD_WIDTH);
        for(size_t i = 0; i < remaining; i++) {
            paddedMessages[i] = StringProcess(inputs[base + i], &messageLengths[i]);
        }

        // 不足 4 个时用首个消息填充
        for(size_t i = remaining; i < SIMD_WIDTH; i++) {
            paddedMessages[i] = new Byte[messageLengths[0]];
            memcpy(paddedMessages[i], paddedMessages[0], messageLengths[0]);
            messageLengths[i] = messageLengths[0];
        }

        // 初始化 SIMD 状态向量
        uint32x4_t state_a = vdupq_n_u32(0x67452301);
        uint32x4_t state_b = vdupq_n_u32(0xefcdab89);
        uint32x4_t state_c = vdupq_n_u32(0x98badcfe);
        uint32x4_t state_d = vdupq_n_u32(0x10325476);

        int blocks = messageLengths[0] / 64;
        for(int block = 0; block < blocks; block++) {
            // 加载4个消息的 x[16] 到 NEON 寄存器
            uint32x4_t x[16];
            uint32_t temp[4];
            for(int j = 0; j < 16; j++) {
                int offset = block * 64 + j * 4;
                for(int k = 0; k < 4; k++) {
                    temp[k] = ((uint32_t)paddedMessages[k][offset]) |
                             ((uint32_t)paddedMessages[k][offset + 1] << 8) |
                             ((uint32_t)paddedMessages[k][offset + 2] << 16) |
                             ((uint32_t)paddedMessages[k][offset + 3] << 24);
                }
                x[j] = vld1q_u32(temp);
            }

            uint32x4_t a = state_a;
            uint32x4_t b = state_b;
            uint32x4_t c = state_c;
            uint32x4_t d = state_d;

            FF_VEC(a, b, c, d, x[0], s11, 0xd76aa478);
            FF_VEC(d, a, b, c, x[1], s12, 0xe8c7b756);
            FF_VEC(c, d, a, b, x[2], s13, 0x242070db);
            FF_VEC(b, c, d, a, x[3], s14, 0xc1bdceee);
            FF_VEC(a, b, c, d, x[4], s11, 0xf57c0faf);
            FF_VEC(d, a, b, c, x[5], s12, 0x4787c62a);
            FF_VEC(c, d, a, b, x[6], s13, 0xa8304613);
            FF_VEC(b, c, d, a, x[7], s14, 0xfd469501);
            FF_VEC(a, b, c, d, x[8], s11, 0x698098d8);
            FF_VEC(d, a, b, c, x[9], s12, 0x8b44f7af);
            FF_VEC(c, d, a, b, x[10], s13, 0xffff5bb1);
            FF_VEC(b, c, d, a, x[11], s14, 0x895cd7be);
            FF_VEC(a, b, c, d, x[12], s11, 0x6b901122);
            FF_VEC(d, a, b, c, x[13], s12, 0xfd987193);
            FF_VEC(c, d, a, b, x[14], s13, 0xa679438e);
            FF_VEC(b, c, d, a, x[15], s14, 0x49b40821);

            GG_VEC(a, b, c, d, x[1], s21, 0xf61e2562);
            GG_VEC(d, a, b, c, x[6], s22, 0xc040b340);
            GG_VEC(c, d, a, b, x[11], s23, 0x265e5a51);
            GG_VEC(b, c, d, a, x[0], s24, 0xe9b6c7aa);
            GG_VEC(a, b, c, d, x[5], s21, 0xd62f105d);
            GG_VEC(d, a, b, c, x[10], s22, 0x2441453);
            GG_VEC(c, d, a, b, x[15], s23, 0xd8a1e681);
            GG_VEC(b, c, d, a, x[4], s24, 0xe7d3fbc8);
            GG_VEC(a, b, c, d, x[9], s21, 0x21e1cde6);
            GG_VEC(d, a, b, c, x[14], s22, 0xc33707d6);
            GG_VEC(c, d, a, b, x[3], s23, 0xf4d50d87);
            GG_VEC(b, c, d, a, x[8], s24, 0x455a14ed);
            GG_VEC(a, b, c, d, x[13], s21, 0xa9e3e905);
            GG_VEC(d, a, b, c, x[2], s22, 0xfcefa3f8);
            GG_VEC(c, d, a, b, x[7], s23, 0x676f02d9);
            GG_VEC(b, c, d, a, x[12], s24, 0x8d2a4c8a);

            HH_VEC(a, b, c, d, x[5], s31, 0xfffa3942);
            HH_VEC(d, a, b, c, x[8], s32, 0x8771f681);
            HH_VEC(c, d, a, b, x[11], s33, 0x6d9d6122);
            HH_VEC(b, c, d, a, x[14], s34, 0xfde5380c);
            HH_VEC(a, b, c, d, x[1], s31, 0xa4beea44);
            HH_VEC(d, a, b, c, x[4], s32, 0x4bdecfa9);
            HH_VEC(c, d, a, b, x[7], s33, 0xf6bb4b60);
            HH_VEC(b, c, d, a, x[10], s34, 0xbebfbc70);
            HH_VEC(a, b, c, d, x[13], s31, 0x289b7ec6);
            HH_VEC(d, a, b, c, x[0], s32, 0xeaa127fa);
            HH_VEC(c, d, a, b, x[3], s33, 0xd4ef3085);
            HH_VEC(b, c, d, a, x[6], s34, 0x4881d05);
            HH_VEC(a, b, c, d, x[9], s31, 0xd9d4d039);
            HH_VEC(d, a, b, c, x[12], s32, 0xe6db99e5);
            HH_VEC(c, d, a, b, x[15], s33, 0x1fa27cf8);
            HH_VEC(b, c, d, a, x[2], s34, 0xc4ac5665);

            II_VEC(a, b, c, d, x[0], s41, 0xf4292244);
            II_VEC(d, a, b, c, x[7], s42, 0x432aff97);
            II_VEC(c, d, a, b, x[14], s43, 0xab9423a7);
            II_VEC(b, c, d, a, x[5], s44, 0xfc93a039);
            II_VEC(a, b, c, d, x[12], s41, 0x655b59c3);
            II_VEC(d, a, b, c, x[3], s42, 0x8f0ccc92);
            II_VEC(c, d, a, b, x[10], s43, 0xffeff47d);
            II_VEC(b, c, d, a, x[1], s44, 0x85845dd1);
            II_VEC(a, b, c, d, x[8], s41, 0x6fa87e4f);
            II_VEC(d, a, b, c, x[15], s42, 0xfe2ce6e0);
            II_VEC(c, d, a, b, x[6], s43, 0xa3014314);
            II_VEC(b, c, d, a, x[13], s44, 0x4e0811a1);
            II_VEC(a, b, c, d, x[4], s41, 0xf7537e82);
            II_VEC(d, a, b, c, x[11], s42, 0xbd3af235);
            II_VEC(c, d, a, b, x[2], s43, 0x2ad7d2bb);
            II_VEC(b, c, d, a, x[9], s44, 0xeb86d391);

            state_a = vaddq_u32(state_a, a);
            state_b = vaddq_u32(state_b, b);
            state_c = vaddq_u32(state_c, c);
            state_d = vaddq_u32(state_d, d);
        }

        // 保存结果并进行字节序转换
        uint32_t result_a[4], result_b[4], result_c[4], result_d[4];
        vst1q_u32(result_a, state_a);
        vst1q_u32(result_b, state_b);
        vst1q_u32(result_c, state_c);
        vst1q_u32(result_d, state_d);

        for(size_t i = 0; i < remaining; i++) {
            states[base + i][0] = ((result_a[i] & 0xff) << 24) |
                                 ((result_a[i] & 0xff00) << 8) |
                                 ((result_a[i] & 0xff0000) >> 8) |
                                 ((result_a[i] & 0xff000000) >> 24);
            states[base + i][1] = ((result_b[i] & 0xff) << 24) |
                                 ((result_b[i] & 0xff00) << 8) |
                                 ((result_b[i] & 0xff0000) >> 8) |
                                 ((result_b[i] & 0xff000000) >> 24);
            states[base + i][2] = ((result_c[i] & 0xff) << 24) |
                                 ((result_c[i] & 0xff00) << 8) |
                                 ((result_c[i] & 0xff0000) >> 8) |
                                 ((result_c[i] & 0xff000000) >> 24);
            states[base + i][3] = ((result_d[i] & 0xff) << 24) |
                                 ((result_d[i] & 0xff00) << 8) |
                                 ((result_d[i] & 0xff0000) >> 8) |
                                 ((result_d[i] & 0xff000000) >> 24);
        }

        // 清理本批次内存
        for(Byte* msg : paddedMessages) {
            delete[] msg;
        }
    }
}

#endif // __ARM_NEON || __aarch64__
