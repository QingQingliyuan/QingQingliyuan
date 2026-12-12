#pragma once
#include "driver.h"
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>
#include <dirent.h>
#include <math.h>
#include <iostream>
#include <iostream>
#include <string>
#include <cstddef>
#include <cstdint>
#include <vector>

typedef unsigned int ADDRESS;
typedef char PACKAGENAME;
typedef unsigned short UTF16;
typedef char UTF8;
typedef unsigned char BYTE;
#define UNI_SUR_HIGH_START (UTF32)0xD800
#define UNI_SUR_HIGH_END (UTF32)0xDBFF
#define UNI_SUR_LOW_START (UTF32)0xDC00
#define UNI_SUR_LOW_END (UTF32)0xDFFF
#define UNI_REPLACEMENT_CHAR (UTF32)0x0000FFFD
#define UNI_MAX_BMP (UTF32)0x0000FFFF
#define UNI_MAX_UTF16 (UTF32)0x0010FFFF
#define UNI_MAX_UTF32 (UTF32)0x7FFFFFFF
#define UNI_MAX_LEGAL_UTF32 (UTF32)0x0010FFFF

inline float matrix[16] = { 0 };

// 读取字符信息
inline void getUTF8(UTF8 *buf, uintptr_t namepy)
{
    UTF16 buf16[32] = {0};
    driver->read(namepy, buf16, 56); // Read 28 UTF16 chars (56 bytes)

    UTF16 *pTempUTF16 = buf16;
    UTF8 *pTempUTF8 = buf;
    UTF8 *pUTF8End = pTempUTF8 + 64; // Limit to 64 bytes
    UTF16 *pEndUTF16 = buf16 + 28;
    while (pTempUTF16 < pEndUTF16)
    {
        if (*pTempUTF16 == 0)
            break;

        if (*pTempUTF16 <= 0x007F && pTempUTF8 + 1 < pUTF8End)
        {
            *pTempUTF8++ = (UTF8)*pTempUTF16;
        }
        else if (*pTempUTF16 >= 0x0080 && *pTempUTF16 <= 0x07FF && pTempUTF8 + 2 < pUTF8End)
        {
            *pTempUTF8++ = (*pTempUTF16 >> 6) | 0xC0;
            *pTempUTF8++ = (*pTempUTF16 & 0x3F) | 0x80;
        }
        else if (*pTempUTF16 >= 0x0800 && *pTempUTF16 <= 0xFFFF && pTempUTF8 + 3 < pUTF8End)
        {
            *pTempUTF8++ = (*pTempUTF16 >> 12) | 0xE0;
            *pTempUTF8++ = ((*pTempUTF16 >> 6) & 0x3F) | 0x80;
            *pTempUTF8++ = (*pTempUTF16 & 0x3F) | 0x80;
        }
        else
        {
            // Skip surrogates or invalid chars to prevent breaking the string
            // break;
        }
        pTempUTF16++;
    }
    if (pTempUTF8 < pUTF8End)
    {
        *pTempUTF8 = '\0';
    }
    else
    {
        *(pUTF8End - 1) = '\0';
    }
}

struct MyTArray
{
    uintptr_t address; // 数组数据的起始内存地址 (Data)
    int count;         // 数组当前包含的元素数量 (Num)
    int max;           // 数组当前分配的最大容量 (Max)
};

struct Vector2 {
	float x;
	float y;

	Vector2() {
		this->x = 0;
		this->y = 0;
	}

	Vector2(float x, float y) {
		this->x = x;
		this->y = y;
	}
};

struct Vector3 {
	float x;
	float y;
	float z;

	Vector3() {
		this->x = 0;
		this->y = 0;
		this->z = 0;
	}

	Vector3(float x, float y, float z) {
		this->x = x;
		this->y = y;
		this->z = z;
	}

};

struct Vector4 {
	float x;
	float y;
	float h;
	float w;

	Vector4() {
		this->x = 0;
		this->y = 0;
		this->h = 0;
		this->w = 0;
	}


	Vector4 (float x, float y, float h, float w) {
		this->x = x;
		this->y = y;
		this->h = h;
		this->w = w;
	}
};

struct FMatrix {
	float M[4][4];
};

struct Quat {
	float x;
	float y;
	float z;
	float w;
};

struct FRotator
{
    float Pitch;
    float Yaw;
    float Roll;
};

struct FTransform {
	Quat Rotation;
	Vector3 Translation;
	Vector3 Scale3D;
	// 当前 DFM SDK 的 FTransform 字段布局是 0x10/0x1C，结构尾部
	// 再补齐到 0x30；Scale3D 前面没有 4 字节空洞。
	std::uint8_t TailPad[8];
};

static_assert(offsetof(FTransform, Rotation) == 0x00,
	"FTransform.Rotation offset mismatch");
static_assert(offsetof(FTransform, Translation) == 0x10,
	"FTransform.Translation offset mismatch");
static_assert(offsetof(FTransform, Scale3D) == 0x1C,
	"FTransform.Scale3D offset mismatch");
static_assert(sizeof(FTransform) == 0x30,
	"FTransform must match UE's 48-byte layout");

struct MinimalViewInfo
{
    Vector3 Location;
    char pa_0014[0x0004]; // 4字节占位
    FRotator Rotation;
    float FOV;
};

struct MAPS1 {
	long int addr;
	long int taddr;
	int type;
	struct MAPS1 *next;
};


typedef struct MAPS1 *PMAPS1;

#define LEN sizeof(struct MAPS)

static uint8_t GetAnsiNameXorKey(uint32_t len)
{
    uint32_t key = 0;
    switch (len % 9)
    {
    case 0:
        key = (((len & 0x1F) + len) | 0x7F) ^ 0x80;
        break;
    case 1:
        key = (((len ^ 0xDF) + len) | 0x7F) ^ 0x80;
        break;
    case 2:
        key = (((len | 0xCF) + len) | 0x7F) ^ 0x80;
        break;
    case 3:
        key = ((33 * len) | 0x7F) ^ 0x80;
        break;
    case 4:
        key = ((len + (len >> 2)) | 0x7F) ^ 0x80;
        break;
    case 5:
        key = ((3 * len + 5) | 0x7F) ^ 0x80;
        break;
    case 6:
        key = ((((4 * len) | 5) + len) | 0x7F) ^ 0x80;
        break;
    case 7:
        key = ((((len >> 4) | 7) + len) | 0x7F) ^ 0x80;
        break;
    case 8:
        key = (((len ^ 0x0C) + len) | 0x7F) ^ 0x80;
        break;
    default:
        key = (((len ^ 0x40) + len) | 0x7F) ^ 0x80;
        break;
    }
    return static_cast<uint8_t>(key);
}

static uint16_t GetWideNameXorKey(uint32_t charLength, uint16_t lengthValue)
{
    uint32_t key = 0;
    switch (charLength % 9)
    {
    case 0:
        key = ((charLength & 0x1F) + charLength + 128) | 0x7F;
        break;
    case 1:
        key = ((charLength ^ 0xDF) + charLength + 128) | 0x7F;
        break;
    case 2:
        key = ((charLength | 0xCF) + charLength + 128) | 0x7F;
        break;
    case 3:
        key = (33 * charLength + 128) | 0x7F;
        break;
    case 4:
        key = (charLength + (static_cast<uint32_t>(lengthValue) >> 8) + 128) | 0x7F;
        break;
    case 5:
        key = (3 * charLength + 133) | 0x7F;
        break;
    case 6:
        key = (((4 * charLength) | 5) + charLength + 128) | 0x7F;
        break;
    case 7:
        key = (((static_cast<uint32_t>(lengthValue) >> 10) | 7) + charLength + 128) | 0x7F;
        break;
    case 8:
        key = ((charLength ^ 0x0C) + charLength + 128) | 0x7F;
        break;
    default:
        key = ((charLength ^ 0x40) + charLength + 128) | 0x7F;
        break;
    }
    return static_cast<uint16_t>(key);
}

inline std::string DecryptAnsiName(uintptr_t address, uint32_t len)
{
    if (address < 0x10000 || len == 0 || len > 1024)
        return {};

    std::string name(len, '\0');
    if (!driver->read(address, name.data(), len))
        return {};

    const uint8_t key = GetAnsiNameXorKey(len);
    for (char &ch : name)
        ch ^= static_cast<char>(key);

    return name;
}

inline std::string DecryptWideName(uintptr_t address, uint32_t len, uint16_t lengthValue)
{
    if (address < 0x10000 || len == 0 || len > 1024)
        return {};

    std::vector<uint16_t> words(len + 1, 0);
    if (!driver->read(address, words.data(), len * sizeof(uint16_t)))
        return {};

    const uint16_t key = GetWideNameXorKey(len, lengthValue);
    words[0] ^= key;
    for (uint32_t i = 2; i < len; i += 2)
        words[i] ^= key;

    std::string result;
    result.reserve(len * 3);
    for (uint16_t ch : words)
    {
        if (ch == 0)
            break;
        if (ch <= 0x7F)
        {
            result.push_back(static_cast<char>(ch));
        }
        else if (ch <= 0x7FF)
        {
            result.push_back(static_cast<char>(0xC0 | (ch >> 6)));
            result.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        }
        else
        {
            result.push_back(static_cast<char>(0xE0 | (ch >> 12)));
            result.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            result.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        }
    }
    return result;
}

// blockBits: 本赛季 SDK 为 18（Stride=2, BlocksBit=18）；旧赛季为 15。
inline std::string GetName(uintptr_t AddrGNames, uint32_t index,
                           int blockBits = 18)
{
    if (AddrGNames < 0x10000 || index == UINT32_MAX)
        return {};

    const uintptr_t blockIndex =
        ((static_cast<uintptr_t>(index) >> blockBits) & 0x1FFF) << 3;
    const uintptr_t blockOffset = 2ULL * (index & 0x3FFFF);
    const uintptr_t namePoolChunk = driver->read<uintptr_t>(AddrGNames + 0x38 + blockIndex);
    if (namePoolChunk < 0x10000 || namePoolChunk >= 0x10000000000ULL)
        return {};

    const uintptr_t entry = namePoolChunk + blockOffset;
    const uint16_t header = driver->read<uint16_t>(entry);
    const uint32_t length = header >> 6;
    if (length == 0 || length > 1024)
        return {};

    const uintptr_t stringAddress = entry + 0x2;
    return (header & 1) != 0
               ? DecryptWideName(stringAddress, length, header)
               : DecryptAnsiName(stringAddress, length);
}

inline FMatrix RotatorToMatrix(FRotator rotation)
{
    float radPitch = rotation.Pitch * M_PI / 180.0f;
    float radYaw = rotation.Yaw * M_PI / 180.0f;
    float radRoll = rotation.Roll * M_PI / 180.0f;

    float SP = sinf(radPitch);
    float CP = cosf(radPitch);
    float SY = sinf(radYaw);
    float CY = cosf(radYaw);
    float SR = sinf(radRoll);
    float CR = cosf(radRoll);

    FMatrix matrix;

    matrix.M[0][0] = (CP * CY);
    matrix.M[0][1] = (CP * SY);
    matrix.M[0][2] = (SP);
    matrix.M[0][3] = 0;

    matrix.M[1][0] = (SR * SP * CY - CR * SY);
    matrix.M[1][1] = (SR * SP * SY + CR * CY);
    matrix.M[1][2] = (-SR * CP);
    matrix.M[1][3] = 0;

    matrix.M[2][0] = (-(CR * SP * CY + SR * SY));
    matrix.M[2][1] = (CY * SR - CR * SP * SY);
    matrix.M[2][2] = (CR * CP);
    matrix.M[2][3] = 0;

    matrix.M[3][0] = 0;
    matrix.M[3][1] = 0;
    matrix.M[3][2] = 0;
    matrix.M[3][3] = 1;

    return matrix;
}

inline FMatrix TransformToMatrix(FTransform transform) {
	FMatrix matrix;
	matrix.M[3][0] = transform.Translation.x;
	matrix.M[3][1] = transform.Translation.y;
	matrix.M[3][2] = transform.Translation.z;
	float x2 = transform.Rotation.x + transform.Rotation.x;
	float y2 = transform.Rotation.y + transform.Rotation.y;
	float z2 = transform.Rotation.z + transform.Rotation.z;
	float xx2 = transform.Rotation.x * x2;
	float yy2 = transform.Rotation.y * y2;
	float zz2 = transform.Rotation.z * z2;
	matrix.M[0][0] = (1 - (yy2 + zz2)) * transform.Scale3D.x;
	matrix.M[1][1] = (1 - (xx2 + zz2)) * transform.Scale3D.y;
	matrix.M[2][2] = (1 - (xx2 + yy2)) * transform.Scale3D.z;
	float yz2 = transform.Rotation.y * z2;
	float wx2 = transform.Rotation.w * x2;
	matrix.M[2][1] = (yz2 - wx2) * transform.Scale3D.z;
	matrix.M[1][2] = (yz2 + wx2) * transform.Scale3D.y;
	float xy2 = transform.Rotation.x * y2;
	float wz2 = transform.Rotation.w * z2;
	matrix.M[1][0] = (xy2 - wz2) * transform.Scale3D.y;
	matrix.M[0][1] = (xy2 + wz2) * transform.Scale3D.x;
	float xz2 = transform.Rotation.x * z2;
	float wy2 = transform.Rotation.w * y2;
	matrix.M[2][0] = (xz2 + wy2) * transform.Scale3D.z;
	matrix.M[0][2] = (xz2 - wy2) * transform.Scale3D.x;
	matrix.M[0][3] = 0;
	matrix.M[1][3] = 0;
	matrix.M[2][3] = 0;
	matrix.M[3][3] = 1;
	return matrix;
}

inline float getDistance3d(Vector3 mxyz, Vector3 exyz)
{
	float x = mxyz.x - exyz.x;
	float y = mxyz.y - exyz.y;
	float z = mxyz.z - exyz.z;
	return sqrt((x) * (x) + (y) * (y) + (z) * (z));
}

inline Vector2 WorldToScreen(Vector3 worldLocation, MinimalViewInfo viewInfo, int width, int height)
{

    FMatrix tempMatrix = RotatorToMatrix(viewInfo.Rotation);
    Vector3 vAxisX(tempMatrix.M[0][0], tempMatrix.M[0][1], tempMatrix.M[0][2]);
    Vector3 vAxisY(tempMatrix.M[1][0], tempMatrix.M[1][1], tempMatrix.M[1][2]);
    Vector3 vAxisZ(tempMatrix.M[2][0], tempMatrix.M[2][1], tempMatrix.M[2][2]);
    Vector3 Delta = {worldLocation.x - viewInfo.Location.x, worldLocation.y - viewInfo.Location.y, worldLocation.z - viewInfo.Location.z};
    Vector3 vTransformed = {
        Delta.x * vAxisY.x + Delta.y * vAxisY.y + Delta.z * vAxisY.z,
        Delta.x * vAxisZ.x + Delta.y * vAxisZ.y + Delta.z * vAxisZ.z,
        Delta.x * vAxisX.x + Delta.y * vAxisX.y + Delta.z * vAxisX.z};

    // 读取FOV

    float fov = viewInfo.FOV;
    float screenCenterX = (width / 2.0f);
    float screenCenterY = (height / 2.0f);

    if (vTransformed.z < 1)
    {
        vTransformed.z = 1;
    }

    return Vector2(
        (screenCenterX + vTransformed.x * (screenCenterX / tanf(fov * ((float)M_PI / 360.0f))) / vTransformed.z),
        (screenCenterY - vTransformed.y * (screenCenterX / tanf(fov * ((float)M_PI / 360.0f))) / vTransformed.z));
}

inline double HX = 180 / M_PI;

inline Vector2 getPointing(Vector3 xyz, Vector3 camera)
{
	Vector2 PointingAngle;
	float zbcx = xyz.x - camera.x;
	float zbcy = xyz.y - camera.y;
	float zbcz = xyz.z - camera.z;
	double pfg = sqrt((zbcx * zbcx) + (zbcy * zbcy));
	PointingAngle.x = (float)atan2(zbcy, zbcx) * HX;
	PointingAngle.y = (float)atan2(zbcz, pfg) * HX;
	return PointingAngle;
}

inline Vector3 MarixToVector(FMatrix matrix) {
	return Vector3(matrix.M[3][0], matrix.M[3][1], matrix.M[3][2]);
}

inline FMatrix MatrixMulti(FMatrix m1, FMatrix m2) {
	FMatrix matrix = FMatrix();
	for (int i = 0; i < 4; i++) {
		for (int j = 0; j < 4; j++) {
			for (int k = 0; k < 4; k++) {
				matrix.M[i][j] += m1.M[i][k] * m2.M[k][j];
			}
		}
	}
	return matrix;
}

struct D3DXMATRIX
{
	float _11;
	float _12;
	float _13;
	float _14;
	float _21;
	float _22;
	float _23;
	float _24;
	float _31;
	float _32;
	float _33;
	float _34;
	float _41;
	float _42;
	float _43;
	float _44;
};

inline std::string xor_string(char* buffer, uint32_t len) {
    std::string name(len, '\0');
    for (auto i = 0; i < len; i++) {
        name[i] = buffer[i] ^ 0xDF;
    }
    name.shrink_to_fit();
    return name;
}

inline FTransform getBone(long int addr) {
	FTransform transform;
	driver->read(addr, &transform, sizeof(FTransform));
	return transform;
}

inline Vector3 getBonePos(FMatrix c2wMatrix, uintptr_t boneArry, int index) {
	FTransform trans = getBone(boneArry + index * 48);
	FMatrix posMatrix = TransformToMatrix(trans);
	Vector3 pos = MarixToVector(MatrixMulti(posMatrix, c2wMatrix));
	return pos;
}

inline D3DXMATRIX ToMatrixWithScale(Quat Rotation, Vector3 Translation, Vector3 Scale3D)
{
	D3DXMATRIX M;
	float X2, Y2, Z2, xX2, Yy2, Zz2, Zy2, Wx2, Xy2, Wz2, Zx2, Wy2;
	M._41 = Translation.x;
	M._42 = Translation.y;
	M._43 = Translation.z;
	X2 = Rotation.x + Rotation.x;
	Y2 = Rotation.y + Rotation.y;
	Z2 = Rotation.z + Rotation.z;
	xX2 = Rotation.x * X2;
	Yy2 = Rotation.y * Y2;
	Zz2 = Rotation.z * Z2;
	M._11 = (1 - (Yy2 + Zz2)) * Scale3D.x;
	M._22 = (1 - (xX2 + Zz2)) * Scale3D.y;
	M._33 = (1 - (xX2 + Yy2)) * Scale3D.z;
	Zy2 = Rotation.y * Z2;
	Wx2 = Rotation.w * X2;
	M._32 = (Zy2 - Wx2) * Scale3D.z;
	M._23 = (Zy2 + Wx2) * Scale3D.y;
	Xy2 = Rotation.x * Y2;
	Wz2 = Rotation.w * Z2;
	M._21 = (Xy2 - Wz2) * Scale3D.y;
	M._12 = (Xy2 + Wz2) * Scale3D.x;
	Zx2 = Rotation.x * Z2;
	Wy2 = Rotation.w * Y2;
	M._31 = (Zx2 + Wy2) * Scale3D.z;
	M._13 = (Zx2 - Wy2) * Scale3D.x;
	M._14 = 0;
	M._24 = 0;
	M._34 = 0;
	M._44 = 1;
	return M;
}

inline FTransform ReadFTransform(long int address)
{
	FTransform Result{};
	Result.Rotation.x = driver->read<float>(address);	// Rotation_X 
	Result.Rotation.y = driver->read<float>(address + 4);	// Rotation_y
	Result.Rotation.z = driver->read<float>(address + 8);	// Rotation_z
	Result.Rotation.w = driver->read<float>(address + 12);	// Rotation_w
	Result.Translation.x = driver->read<float>(address + 16);	// /Translation_X
	Result.Translation.y = driver->read<float>(address + 20);	// Translation_y
	Result.Translation.z = driver->read<float>(address + 24);	// Translation_z
	Result.Scale3D.x = driver->read<float>(address + 28);	// Scale_X
	Result.Scale3D.y = driver->read<float>(address + 32);	// Scale_y
	Result.Scale3D.z = driver->read<float>(address + 36);	// Scale_z
	return Result;
}

// 获取骨骼3d坐标
inline Vector3 D3dMatrixMultiply(D3DXMATRIX bonematrix, D3DXMATRIX actormatrix)
{
	Vector3 result;
	result.x =
		bonematrix._41 * actormatrix._11 + bonematrix._42 * actormatrix._21 +
		bonematrix._43 * actormatrix._31 + bonematrix._44 * actormatrix._41;
	result.y =
		bonematrix._41 * actormatrix._12 + bonematrix._42 * actormatrix._22 +
		bonematrix._43 * actormatrix._32 + bonematrix._44 * actormatrix._42;
	result.z =
		bonematrix._41 * actormatrix._13 + bonematrix._42 * actormatrix._23 +
		bonematrix._43 * actormatrix._33 + bonematrix._44 * actormatrix._43;
	return result;
}

// 计算旋转坐标
inline Vector2 rotateCoord(float angle, float objectRadar_x, float objectRadar_y)
{
	Vector2 radarCoordinate;
	float s = sin(angle * M_PI / 180);
	float c = cos(angle * M_PI / 180);
	radarCoordinate.x = objectRadar_x * c + objectRadar_y * s;
	radarCoordinate.y = -objectRadar_x * s + objectRadar_y * c;
	return radarCoordinate;
}

inline D3DXMATRIX D3DXMatrixMultiply(D3DXMATRIX Pm1, D3DXMATRIX Pm2)
{
	D3DXMATRIX Pout;
	Pout._11 = Pm1._11 * Pm2._11 + Pm1._12 * Pm2._21 + Pm1._13 * Pm2._31 + Pm1._14 * Pm2._41;
	Pout._12 = Pm1._11 * Pm2._12 + Pm1._12 * Pm2._22 + Pm1._13 * Pm2._32 + Pm1._14 * Pm2._42;
	Pout._13 = Pm1._11 * Pm2._13 + Pm1._12 * Pm2._23 + Pm1._13 * Pm2._33 + Pm1._14 * Pm2._43;
	Pout._14 = Pm1._11 * Pm2._14 + Pm1._12 * Pm2._24 + Pm1._13 * Pm2._34 + Pm1._14 * Pm2._44;
	Pout._21 = Pm1._21 * Pm2._11 + Pm1._22 * Pm2._21 + Pm1._23 * Pm2._31 + Pm1._24 * Pm2._41;
	Pout._22 = Pm1._21 * Pm2._12 + Pm1._22 * Pm2._22 + Pm1._23 * Pm2._32 + Pm1._24 * Pm2._42;
	Pout._23 = Pm1._21 * Pm2._13 + Pm1._22 * Pm2._23 + Pm1._23 * Pm2._33 + Pm1._24 * Pm2._43;
	Pout._24 = Pm1._21 * Pm2._14 + Pm1._22 * Pm2._24 + Pm1._23 * Pm2._34 + Pm1._24 * Pm2._44;
	Pout._31 = Pm1._31 * Pm2._11 + Pm1._32 * Pm2._21 + Pm1._33 * Pm2._31 + Pm1._34 * Pm2._41;
	Pout._32 = Pm1._31 * Pm2._12 + Pm1._32 * Pm2._22 + Pm1._33 * Pm2._32 + Pm1._34 * Pm2._42;
	Pout._33 = Pm1._31 * Pm2._13 + Pm1._32 * Pm2._23 + Pm1._33 * Pm2._33 + Pm1._34 * Pm2._43;
	Pout._34 = Pm1._31 * Pm2._14 + Pm1._32 * Pm2._24 + Pm1._33 * Pm2._34 + Pm1._34 * Pm2._44;
	Pout._41 = Pm1._41 * Pm2._11 + Pm1._42 * Pm2._21 + Pm1._43 * Pm2._31 + Pm1._44 * Pm2._41;
	Pout._42 = Pm1._41 * Pm2._12 + Pm1._42 * Pm2._22 + Pm1._43 * Pm2._32 + Pm1._44 * Pm2._42;
	Pout._43 = Pm1._41 * Pm2._13 + Pm1._42 * Pm2._23 + Pm1._43 * Pm2._33 + Pm1._44 * Pm2._43;
	Pout._44 = Pm1._41 * Pm2._14 + Pm1._42 * Pm2._24 + Pm1._43 * Pm2._34 + Pm1._44 * Pm2._44;
	return Pout;
}

/* 计算3D坐标距离 */
inline float getDistance3d(float zx, float zy, float zz, float dx, float dy, float dz) {
	float x,y,z;
	x = zx - dx;
	y = zy - dy;
	z = zz - dz;
	return (float)(sqrt(x * x + y * y + z * z));
}

inline Vector3 getBoneXYZ(long int humanAddr, long int boneAddr, int Part)
{
	// 获取Bone数据
	FTransform Bone = ReadFTransform(boneAddr + Part * 48);
	// 获取Actor数据
	FTransform Actor = ReadFTransform(humanAddr);
	D3DXMATRIX Bone_Matrix = ToMatrixWithScale(Bone.Rotation, Bone.Translation, Bone.Scale3D);
	D3DXMATRIX Component_ToWorld_Matrix =
		ToMatrixWithScale(Actor.Rotation, Actor.Translation, Actor.Scale3D);
	Vector3 result = D3dMatrixMultiply(Bone_Matrix, Component_ToWorld_Matrix);
	return result;
}
