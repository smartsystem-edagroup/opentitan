// Copyright lowRISC contributors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

#include <stdint.h>

#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

#include "sw/device/lib/testing/test_framework/ottf_main.h"
#include "sw/device/lib/testing/test_framework/check.h"
#include "sw/device/lib/dif/dif_uart.h"

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"

//import from AES test
#include "sw/device/lib/arch/device.h"
#include "sw/device/lib/base/mmio.h"
#include "sw/device/lib/base/bitfield.h"
#include "sw/device/lib/base/memory.h"


//generated with regtool.py
#include "aes_regs.h"

#include <stdbool.h>
#include <string.h>
#include "mbox.h"

#include "idma.h"
#include "cluster.h"
#include "utils.h"
#include "hashmap.h"
#include "titancfi_hash_table.h"

#define N_BYTES 4096
#define N_WORDS (N_BYTES/4)

static buffering_2d_t buffer2d;
static hash_table_t ht;

// static uint32_t weight_matrix[N_WORDS] = {
//   0xf5b5473, 0x7cde283d, 0x6f665c34, 0x6b443358, 0x9ed6f9d2, 0xdd5cbd7e, 0x3ac50e49, 0x8745caea, 0xc7099531, 0xbbd0901b, 0x212de8ff, 0x47194586, 0xf6751ffa, 0x214f5eec, 0x1e92595f, 0x4c93201b, 0x15f6692d, 
// 0x45ec0638, 0x90327ef7, 0xff7287f9, 0x38a9f093, 0x7f0903dc, 0xab03154a, 0x87ac69ce, 0x58204828, 0x96ed6aaf, 0xd32846c0, 0xadd5fb7a, 0xb26ec02b, 0x8bd4d1d8, 0xb3b34c76, 0xa6f5e288, 0x5ddf2234, 
// 0x589b1c8f, 0x37393a2c, 0x6907b1c4, 0xb0e6cba2, 0xaf57eaa3, 0xc4806fef, 0xae4bcbd2, 0x1f55e7a0, 0x4b844080, 0xb8bb2621, 0x30ec1604, 0xe3400b1d, 0xa3b28183, 0x82614464, 0x26fab373, 0xdfc6b24f, 
// 0xf0f54238, 0x2b060f1d, 0xc354f166, 0x8a0fc2f7, 0xde71b7b5, 0x56297639, 0x83e32214, 0x741a3008, 0xa6fbde96, 0x5bad8624, 0xc9a568fd, 0xe097938d, 0xec8e54ba, 0x50cc5845, 0xb5395e1c, 0xd5e8440e, 
// 0x6d38886b, 0x24a0e1ca, 0xe498b12f, 0x9572806f, 0x5006ae9c, 0x945195cf, 0x9c830eb5, 0x87b2f8d2, 0xcd581e71, 0xc738df7, 0xa69e2929, 0xe3e2722d, 0x9240e065, 0xc9fc9ce6, 0x57f9082c, 0x32fe81ef, 
// 0xf5942f85, 0xbec5b1ba, 0x7960861c, 0x99ffb247, 0xe7dc23b4, 0xf009c130, 0x15b40ebd, 0x737769f3, 0x3a470243, 0x657f27e3, 0xd45d04ca, 0x1e33fa76, 0x90f3d026, 0x1f911800, 0x6009e3c8, 0xf43f22bd, 
// 0x651050b0, 0xce65a222, 0x3bc7efc8, 0xb1c9e783, 0x5765b2f5, 0x1c58dff9, 0x2148dc61, 0x26037547, 0x4f5c976f, 0xebb73cf4, 0x99ce6364, 0x8f795d21, 0x86a44a4b, 0xb66d07d, 0x424eff7b, 0xa471b7c2, 
// 0x36b4e991, 0x29f2fb6b, 0xf930f297, 0x4090845f, 0x2b085c67, 0x72890d26, 0x97bb8874, 0x580c38c2, 0xdec9e0d8, 0x23087f9c, 0x41ae4a68, 0xee5fd4bd, 0x2dfd1d93, 0xae09c766, 0x3ed6ca03, 0x5fdfc339, 
// 0x125107de, 0xc4691c52, 0xe5fda35b, 0x779a4d1b, 0xfb09c554, 0xfef2bae6, 0xec784f25, 0xbd51e568, 0x337b1c26, 0x942c9253, 0x580318be, 0x308895e2, 0x5711174, 0x7d1ba15b, 0x6f6f29f, 0xd83c81d4, 
// 0xa1792eb6, 0x8ffd4b4d, 0x1bfcf259, 0xecaaa252, 0x70c31a45, 0x85086722, 0xbee62ce6, 0x1e892efd, 0x99f46b5b, 0x9fac2a3e, 0x6b10c9e8, 0x485aef7, 0x22cabc8, 0xc65c491f, 0xbfd520d7, 0xf8d65d25, 
// 0x96525f87, 0x8441b33, 0x70604905, 0x5bdda5d8, 0xdd6b3ed8, 0xb5a9c682, 0xd1c558f2, 0x6fa8dee8, 0x1b38aa73, 0xe308daf9, 0xf6d4fe9c, 0x3ae58138, 0x81720e56, 0x85eba557, 0x5b67ca13, 0x6103c2e1, 
// 0xf2b16780, 0x92d9c6cc, 0x10ca1763, 0xf9c13b03, 0x56ab2550, 0x40e0e9, 0x81460db0, 0xcadee92e, 0x42370ef5, 0xd9fba168, 0x58dbf9c, 0xcde748b3, 0xc8a7ba90, 0xfd502ec9, 0xfd73d2cf, 0x736d7e0a, 
// 0x418f110c, 0x3804872e, 0x328727d1, 0xdc1c698a, 0x26b1bacd, 0xd3a25588, 0x8efc15be, 0x1bcf4c94, 0xa00de4c6, 0x51c5ea24, 0xe7aba17c, 0x4a809bea, 0xdda79823, 0x3a9a7bf2, 0xcfbcf809, 0x7822b854, 
// 0xf24b3a3d, 0xa324116b, 0x3e03b2c2, 0x575b20a1, 0x37f34ab0, 0x23864dc0, 0x24787ca5, 0xeef3269e, 0xddb19295, 0xc8ef52b9, 0x90d4d6b1, 0x897564b7, 0x183e2137, 0xe199756b, 0x1ecd6878, 0x6360f882, 
// 0x4fa0ebc2, 0x3985ceaf, 0xa70b5647, 0xe4f71384, 0xf67b00ec, 0x63904beb, 0xaa694e44, 0xc384654b, 0x5a95e1c6, 0x10cce006, 0xc8c4945e, 0x4ca1ed58, 0x4c1fc30a, 0x3adb6a3c, 0xa5013b83, 0x67aaf381, 
// 0xcde5d125, 0xdaf1c2dd, 0x94969bf3, 0x689720fc, 0x73c26e66, 0x3a34eaf0, 0xbbe3b106, 0x727cd059, 0x70872675, 0x13279e71, 0xd6f925bc, 0x209bec0b, 0xedac44f1, 0x9158fe91, 0xf8d52cad, 0x2282df7c, 
// 0x12f23c59, 0x2da770f6, 0x1c44ed9d, 0x44d81c78, 0xd95fa7bb, 0x12e2435a, 0x99cee807, 0xbc98e37, 0x5d4877e3, 0x7124988a, 0xccc93f5a, 0x7cf628de, 0xed03a6bc, 0x88ac234d, 0x932c8b7f, 0x462d32c8, 
// 0x6a87cb57, 0xd8d0213b, 0x123198f8, 0xead929ae, 0x7206ae6, 0x5469569c, 0xbf1c9c41, 0xa59a1ea4, 0x44fed785, 0xfa4ad989, 0x42b164d7, 0xedf00269, 0xb6f43575, 0x497c334c, 0x3982eef7, 0x3589bd0a, 
// 0x346b5611, 0x838ce744, 0x41a12fc0, 0x8def309, 0xaadcfe09, 0xa3c09fb0, 0xac985619, 0x8e10853e, 0x148afcbb, 0xe7dd9f31, 0x79117085, 0xa2a2f24f, 0x7ad70848, 0x4c30bb94, 0x5dca64cb, 0x3ab0d959, 
// 0xb62e1b1e, 0x4685534e, 0xdf110ba3, 0xc760c91c, 0x43767457, 0x2d71d7df, 0x26b8e44f, 0x93d7016c, 0x1e5814b2, 0x854714a9, 0x9bc8d08e, 0x2d6d796f, 0xeb23be10, 0xb15c40df, 0xe8f39807, 0x56fec6b, 
// 0x991752c5, 0xb49594d1, 0x6dd368be, 0x451985c2, 0x26e8bd2c, 0x8253e8c, 0xbd0fa1b0, 0x867ec15c, 0x3011451e, 0x65d747b9, 0xd6b02088, 0x25088d51, 0xab4ed578, 0xb3b63125, 0xf86f5ea0, 0x9a50b838, 
// 0x953c701d, 0x8f9d9588, 0xb2adccca, 0x2bbc8b97, 0x54b20f0b, 0x57a0459c, 0x7f6e5371, 0x8ae124b0, 0xfc239f86, 0xa49f4d5, 0x343517a4, 0x636293a8, 0xf365fe41, 0xb6a15d47, 0x35060e0c, 0x6f7b43c, 
// 0x855d8fb7, 0xe2298705, 0xa244ac3, 0xf0c96b7, 0xc8e19b73, 0xfbf14653, 0x21c3605b, 0x4944ffc6, 0x4b243945, 0xf30e2856, 0x589338fa, 0x52e0a51a, 0xbb93fda8, 0x9f9054dd, 0xe10e311f, 0x763dd01c, 
// 0x90e179e3, 0xff126760, 0x50dde5f, 0x80b0500c, 0xd680514a, 0x4b514abe, 0x228e7cb5, 0x3180f19d, 0x41d2fc8e, 0x56fa4039, 0x9f0f4a28, 0xad02b7f8, 0xde29535c, 0xd78fa0f6, 0x704b8f1, 0x13b926f1, 
// 0x1fae2e69, 0xbf2875e8, 0xd4bdb465, 0x4a899efb, 0x5acc5593, 0xcb895910, 0x83124101, 0xb5a7d415, 0xf3ae1e9a, 0xaa26597e, 0x9e6ddc29, 0x3b2c0d, 0xadc763c5, 0xe4e012aa, 0xe7b46107, 0x67acc944, 
// 0x36f61ca3, 0x4cecbf1f, 0xd92a737a, 0xb0359ced, 0xf187f43d, 0xfc44e98c, 0x456a2965, 0xd367279f, 0x66a4090a, 0x79326953, 0x3cbf97fd, 0x5ee88b3b, 0x3ec7649, 0x7460cd39, 0x5f542408, 0xbe036a97, 
// 0xecf81386, 0x4b5355da, 0xe7f637ed, 0x7daf4deb, 0x718e39b0, 0xec1801eb, 0x735ba2b9, 0x7e28003b, 0xb0082429, 0x416ffaeb, 0x47cbdb78, 0xedcb6448, 0xccb61e6a, 0x98007c4b, 0x4cb178c5, 0x382b1c72, 
// 0x62fad151, 0x719e3a01, 0xe50fce49, 0x2d982fe7, 0xc1fedabb, 0xd2b12057, 0xa332f63a, 0xd2c7536a, 0x66efc2c0, 0x5caabfa7, 0x3d4b4d03, 0x612dedfa, 0x9d6dbba3, 0x911cb411, 0x24a10367, 0x8740463f, 
// 0x60905fd8, 0x5c4ca945, 0x5987a8fc, 0xf2e4aeed, 0x135cd63d, 0xed483221, 0xee87e3f9, 0x44729169, 0x1cb23ea7, 0xf16fab03, 0x5b797e47, 0xcb07b147, 0x4b6a4f2d, 0x8c9d1f7e, 0x6e80af87, 0x28a756e2, 
// 0xf1f347c3, 0x780f8289, 0x2c4cb90e, 0x21678684, 0xb72391e2, 0x3410702e, 0x764b3b6a, 0x6a15b389, 0x3862a05f, 0xa164b055, 0x4a675b4a, 0xba3df821, 0x70a471ab, 0xf67eacbf, 0xb9edeab5, 0xa19f15e, 
// 0x6450b76, 0x3f117e49, 0x9b83b947, 0xfe59ec34, 0x7a858e, 0x5d3832a0, 0x6e865c49, 0xd63c0bcc, 0x8d9dcc76, 0xf43d37f2, 0xa66cb44a, 0x9f362b9d, 0xe6712f0f, 0x21ebf93, 0x583ee340, 0xbd7e7dea, 
// 0x876a79d1, 0xf78d64b3, 0xf168112d, 0x2e131640, 0x5f63827b, 0x50a44637, 0x8474b290, 0x76649ef0, 0xab3d4a85, 0x3a5c3e33, 0x331fab3e, 0xe068de36, 0x11a00732, 0xc086495e, 0x382e43f7, 0x1c066774, 
// 0x5a4e1a52, 0x938a8018, 0x620b74de, 0x15d7a923, 0x3a5ba8ef, 0x8e7c35d2, 0x1ca3d610, 0x26a760d0, 0x17a8dd2a, 0xaed14dc7, 0x41ec3a48, 0x61fa194f, 0x6149be81, 0x20f8baed, 0xaab45a74, 0xc6325748, 
// 0xacf3a1e7, 0xcd17cd03, 0x3455839a, 0x7f1ce730, 0xfaf04c94, 0x70bafd9b, 0x56119902, 0xad063007, 0x5871e40a, 0x563e905c, 0x3509e4c7, 0x8da8b991, 0xfda33920, 0xd0f01d5, 0xe4f4903b, 0x5a68d07c, 
// 0x65637359, 0x49e68f78, 0xcf63c25c, 0xc37fbf27, 0xd710193c, 0xd7f39def, 0x29d15f3a, 0x22ce4065, 0xa9b8184a, 0xfafb84f, 0xd7b05efc, 0x51b3ad1d, 0x102aecf5, 0xba0a71a1, 0x21e8720d, 0x24bedb43, 
// 0x56e37f16, 0x50a33627, 0x28bf3fed, 0xa01bef29, 0x6954eaaa, 0xe543ccdb, 0xb4435820, 0x98da8846, 0x27b6967a, 0xd5223382, 0x8961b94e, 0x38a21799, 0x3d3e645b, 0x18343ad1, 0x709c06f7, 0x60bb3733, 
// 0xc6445a9c, 0x83b5d963, 0x2e539702, 0xec6d4105, 0x60e3c9ba, 0xff61d11d, 0xb64b25cd, 0x985fce36, 0x34a15eff, 0x5201d710, 0x2c3b199, 0x909ffa3d, 0x5541b532, 0x672172ff, 0xc1242b4a, 0x90d38c8c, 
// 0x486b995b, 0x4dfebc92, 0xad1cf079, 0xa45edab9, 0x1ef8a3ca, 0x418ec750, 0x6bf3eebc, 0x5b5af0f4, 0x95f8da6c, 0xf01f5f8e, 0xcb32a408, 0x74fbb908, 0x4ded704c, 0x764d4d4e, 0x45181abf, 0xbc3522d7, 
// 0x70023b9d, 0xbaa6b2a6, 0xea7d3e0b, 0xca972a31, 0x1b884dc4, 0x5bfc1f12, 0x291f1b18, 0x93c103ac, 0xbc7800af, 0xb412c7d, 0x1f29367, 0xb803c513, 0x3fefcbc, 0x724cc680, 0x29a2ee12, 0x9429e77b, 
// 0x190cce08, 0xc1e25406, 0xf58a22d7, 0x56b24d0d, 0x6d5eeda8, 0xf73f2f5b, 0x88d3e9fb, 0x9ba3e84d, 0x8cf809be, 0xc1b2ce68, 0x9b85b45a, 0xe975d5b4, 0xc13c749c, 0xcc0ac5c1, 0xa0ad0a70, 0x75f8557b, 
// 0x69951dfe, 0x7532fb9f, 0xf729af1c, 0x33d691fd, 0x32f37086, 0xc6c345dd, 0xd517cfbb, 0x9c75cf22, 0x3b9d55e3, 0xdf31235f, 0x39f9b269, 0xbe5ad9c1, 0xacffbda4, 0xb7e0e94f, 0xd91a6372, 0x8e0f46ea, 
// 0x493e05e2, 0xabed1fd8, 0xf0a19ed9, 0x501e1617, 0x41ec7bdb, 0x6415d221, 0xfdc5c53e, 0xab6f8b60, 0x2bf31399, 0x5d4e4bca, 0x7f92a1d9, 0x924accc4, 0x2f52ac7a, 0x3c722731, 0x58e18996, 0x92193f13, 
// 0xe0288f88, 0xdfafbe01, 0x53348e7a, 0xf14a39ee, 0xdfd2f3c7, 0xe4c45919, 0x9263564d, 0xc6843317, 0xe36f04c7, 0x3b23205d, 0x700f4554, 0x8ff5d36b, 0x5b7e51ef, 0x309dd6fd, 0x1708b4ea, 0x13f3a057, 
// 0xf81a8dd3, 0x2d84ab8e, 0x2ab55459, 0x2cbafcb7, 0x87ca2be4, 0x4c05eb0, 0xee39797a, 0xb4f5667b, 0x1bce9baa, 0x252b192b, 0x8f0440dd, 0x753a83e0, 0x2df5244d, 0xe2d267aa, 0xc2edf9bf, 0x45900755, 
// 0xa8037c9a, 0xfd9eeb65, 0x7910fb71, 0x4fd2708a, 0x60fc2c50, 0x9234def1, 0x7876365b, 0x4e5cd7a, 0x4451e21f, 0x4919fed7, 0x8b52477a, 0x4413eef9, 0x2c559b3e, 0x90ab4405, 0x1e5c3110, 0x1693394, 
// 0x218b4d0f, 0x601656ea, 0x547f16e8, 0x770d4232, 0x1085b07b, 0x7d685d4a, 0xad451068, 0xfdb5055e, 0x80537ea6, 0x344fc5ce, 0x4bff2f7d, 0x8aa7cbe5, 0xd9b11701, 0x853c666, 0x78a14332, 0xc23f724c, 
// 0x3dae390a, 0xec3fc90d, 0x6873b3b7, 0x2e45791, 0x69cad7a9, 0x478275e2, 0x7d75b7e8, 0x393f8f63, 0xd9f2b24a, 0x234b8cc3, 0x63396106, 0x2ff38ecf, 0x47c23de9, 0xddf870d5, 0x8bad97b, 0x485e4113, 
// 0x81976b60, 0x6465e210, 0x36f5f54f, 0xc282d0c7, 0x500206aa, 0x726aebc7, 0x15520df7, 0x47dd78e7, 0xe8997cac, 0x8c1d829c, 0x1ddee587, 0x5de1ed66, 0x7917965, 0x9f327971, 0x899c2978, 0x53891857, 
// 0xe31a14a1, 0xbb00b87d, 0x95a54fa1, 0xe949ae9e, 0xa2c3912b, 0x125d9a41, 0x98815d0d, 0x57665978, 0xc0c84385, 0x1ea9540e, 0x50e9f157, 0x95149dba, 0xed509c5c, 0x8f6dbbc9, 0xc4b7f5e4, 0xe622a794, 
// 0x590ad8b6, 0xa3c4455e, 0x6319aa8c, 0x2f415c6e, 0x9d4ff827, 0xc8509c84, 0xd585f2af, 0xb1276410, 0x27728c5e, 0xd38a3ddd, 0x59622fdf, 0xc7a74692, 0x2cb6cbde, 0x64320ffa, 0x57262a68, 0x5acac21c, 
// 0xd756251b, 0xe22aac81, 0xba9b8146, 0xa6c1101c, 0xc132eb07, 0xc985a9c4, 0x72a8bd75, 0x838159a9, 0x30b4c150, 0x5f0e00e3, 0x4686e25f, 0x1f3cda27, 0x5d75a806, 0x958290d2, 0x25688a24, 0xafcd40c8, 
// 0xb7d5cbda, 0x5b649da3, 0x16002bcb, 0x8257dd0a, 0x23750da0, 0x18579ee5, 0xfef41328, 0x914e7b8e, 0x9edf9714, 0x842fd9bb, 0xc0134f8d, 0x37ec90c3, 0xa88b2daf, 0xad3e7ca9, 0x916cbc5f, 0x30b0957, 
// 0x84edb809, 0xae76a8f2, 0x1440ae73, 0x46f67b8b, 0xe03037c7, 0x3b03048e, 0x75cb6953, 0xc1915cb6, 0x36023c9, 0x64687888, 0x385383ac, 0xc6065491, 0xcb8e2c93, 0x8b173ced, 0x1cac2039, 0x1ff1f65c, 
// 0x73acd553, 0xf1e34f9, 0xf7d9de7, 0x1d24c2e7, 0xaf03f042, 0xbd89920d, 0xebf1de33, 0xb67df3d2, 0xa39108d5, 0x1e5ab0aa, 0x3775e13c, 0xb7a739c9, 0xc23fa730, 0x383da7c8, 0x46779784, 0x54292cd4, 
// 0x19661236, 0x93df3982, 0xdbcf2ed0, 0x1a6a46aa, 0xed8856a5, 0x7633f407, 0x69dd23fe, 0xac8db37d, 0x5c77f00f, 0xf75351e4, 0x872520ca, 0x2a7f0c8f, 0x106867d, 0x53072946, 0x433ac7fc, 0xd68b3994, 
// 0xf7cc4909, 0x9af0194c, 0xb136f9a, 0xac34bb26, 0x12fb0b67, 0x77e1c040, 0xd3f0373a, 0x90129c5f, 0x1d6e346b, 0x684380d2, 0xdefb636a, 0x79b1a469, 0x17437358, 0x23c408c5, 0xe6ca4ead, 0x819e5b55, 
// 0xcbb31fb9, 0xf99d9929, 0xac2b678b, 0xad5363d7, 0xe53e3448, 0x6556f007, 0x79d23852, 0x5125426b, 0x236f28d0, 0x2edc2be9, 0x1f6b37e5, 0x6eafa19c, 0xdf121fa7, 0x5f3ecb1, 0x4ebdc539, 0x31c5c6bb, 
// 0x9a6d4d07, 0xf513f718, 0xb3ae5d27, 0x1ca196d5, 0x8ff3f0c, 0x113ae982, 0x32f190ae, 0xf13399d9, 0x9cb9a51b, 0xf87cd74f, 0x3a97a8fc, 0xcb193714, 0x1941f26f, 0x20b07432, 0xfcb53c41, 0xd9acf81a, 
// 0x99793c7c, 0xc9ddfb77, 0xe941c443, 0x424635d2, 0xed26840f, 0xe0247848, 0x94b06abe, 0xe2e3128b, 0x59e2f2ac, 0x66f4bac5, 0xea474708, 0x255f14a7, 0x3dd14956, 0x78462abe, 0x769717bc, 0x255d7335, 
// 0x508e2a16, 0x6ac6c9e9, 0xd2aaa131, 0xcd9555f1, 0xdf045dbe, 0xa9d4c895, 0x4d7e092f, 0x8918c761, 0x5528d926, 0xf95f697c, 0xd369a8e7, 0xac7c6196, 0xde93de3, 0x6cd576a7, 0x61cf46d, 0x88a08051, 
// 0xb7a2b90a, 0x42d8aaa8, 0x5435b540, 0x253b9669, 0x9050370e, 0xf8fe1592, 0xb49a857a, 0x1ce069ef, 0x307ff410, 0x775d9d82, 0x8a1df188, 0x825c0141, 0xf1165bbe, 0xd1db992d, 0xe9a16c6, 0x40c55893, 
// 0xbd140519, 0xd55991f3, 0x7940309d, 0x6f65f1ad, 0x556e1528, 0x389b983c, 0xd01d7860, 0xfb788f9c, 0x97e961e, 0xd07c63a4, 0x345db1d2, 0x391861c2, 0x58164797, 0xa65f7228, 0xeb5bfb13, 0x63d61c95, 
// 0xce29819d, 0x1e1ed3d7, 0xfcf70b1d, 0x48e9b2f6, 0x121b5202, 0x9bc65631, 0xd59a3c6, 0xa4840de2, 0x31af6a3a, 0xdf8877ba, 0xe4526a44, 0xf4f694dd, 0x19522400, 0xe841747d, 0x9ef9a6a5, 0x75accbe9, 
// 0xe8f6e467, 0x9d9e72d6, 0xa744a12, 0x8e6706ef, 0xd506fc75, 0xaaa57fc8, 0x77c3883d, 0xb905aee3, 0xcc143902, 0x901ee836, 0xd5284eda, 0x23b02f1c, 0xde2f23e, 0xf0489d9a, 0xc22ca7da
// };




//#########################################################
//############## SIMULAZIONE TILING########################
/* 

CLUSTER_MAIN_CORE fa ciclo su una matrice di N words (pesi cifrati) che manda in "tiles" di M bytes

PROBLEMA:
    - dobbiamo far si che OT riconosca di essere all'interno di uno specifico tiling loop,
      in modo che l'operazione di aes_init() dell'acceleratore AES avvenga correttamente,
      ovvero selezionando l'IV giusto. 
POSSIBILE SOLUZIONE:

    ################################
    ***In Deeploy***
    - aggiungere in cl_task un campo "tiling_id" (uint32_t) in modo da permettere l'identificazione della matrice a cui 
      appartiene il tile all'interno del tiling loop. Si potrebbe calcolare l'hash md5 (o simile) della string contenuta
      nel parametro ${size} e troncarlo a 32bit:

      ${size} = "DeeployNetwork_TILING_CODEGEN_L1__MERGE_CONVRQ_PASS_3_weight_size[TILING_I]"
      md5(${size}) = 0f6c1a6d9c5b3a3c2c8e1c6a4f9d9c58

      cl_task.tiling_id = 0x0f6c1a6d;
    #################################### !!! ->in una singola iterazione di tiling vengono trasferite più tiles di diverse matrici

    QUI:
    DeeployNetwork_TILING_CODEGEN_L1__MERGE_CONVRQ_PASS_3_weight_size
    sono memorizzati i size delle tiles dei weights. In questo caso abbiamo 2 tiles, una da 51264 e una da 22464.
    ========> da qui si nota che il parametro L1 size di Deeploy deve essere basato sulla L1 disponibile in OT
    ========> di default ora Deeploy imposta un L1 size di 64K : troppo considerando che OT mette a disposizione 64K totali.

    Su OT possiamo tenere traccia del tiling eseguito/da eseguire 
    tramite una lista/map che contenga (key, value) pairs corrispondenti a (tiling_id, sent_bytes)
    così sarà possibile aggiornare l'IV da usare con la formula
    count(IV_new) = count(IV_old) + AES_offset 
                  = count(IV_old) + (sent_bytes/16) 
    
    (Da verificare) L'IV in OT, nel caso di AES_CTR è composto da 128bit (16 bytes).
                    - 96bit di counter
                    - 32 bit di nonce 
    
    Basta quindi aggiornare i primi 96 bit sommando (sent_bytes/16)


*/
//#########################################################









//### AES CTR ###

static const uint32_t AesKey[8] = {
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF
};

static const uint32_t AesIv[4] = {
    0x00000000, 0x00000000,
    0x00000000, 0x00000000
};

//AES utils

uint32_t _aes_get_keyreg(uint32_t idx){
    uint32_t reg_offset[8*2] = {
        AES_KEY_SHARE0_0_REG_OFFSET,
        AES_KEY_SHARE0_1_REG_OFFSET,
        AES_KEY_SHARE0_2_REG_OFFSET,
        AES_KEY_SHARE0_3_REG_OFFSET,
        AES_KEY_SHARE0_4_REG_OFFSET,
        AES_KEY_SHARE0_5_REG_OFFSET,
        AES_KEY_SHARE0_6_REG_OFFSET,
        AES_KEY_SHARE0_7_REG_OFFSET,
        AES_KEY_SHARE1_0_REG_OFFSET,
        AES_KEY_SHARE1_1_REG_OFFSET,
        AES_KEY_SHARE1_2_REG_OFFSET,
        AES_KEY_SHARE1_3_REG_OFFSET,
        AES_KEY_SHARE1_4_REG_OFFSET,
        AES_KEY_SHARE1_5_REG_OFFSET,
        AES_KEY_SHARE1_6_REG_OFFSET,
        AES_KEY_SHARE1_7_REG_OFFSET
    };
    return reg_offset[idx];
}

uint32_t _aes_get_ivreg(uint32_t idx){
    uint32_t reg_offset[4] = {
        AES_IV_0_REG_OFFSET,
        AES_IV_1_REG_OFFSET,
        AES_IV_2_REG_OFFSET,
        AES_IV_3_REG_OFFSET
    };
    return reg_offset[idx];
}

uint32_t _aes_get_datainreg(uint32_t idx){
    uint32_t reg_offset[4] = {
        AES_DATA_IN_0_REG_OFFSET,
        AES_DATA_IN_1_REG_OFFSET,
        AES_DATA_IN_2_REG_OFFSET,
        AES_DATA_IN_3_REG_OFFSET
    };
    return reg_offset[idx];
}




void aes_init(uint32_t* aes_iv, uint32_t *aes_key) {

  mmio_region_t aes;
  uint32_t reg;

  uint32_t* tcdm = (uint32_t*) TCDM_BASE;

  //printf_init();
  utils_entropy_init();

  int next = 0;

  //printf("[OpenTitan🐯] AES Setup START\r\n");

  aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);

  // Reset the IP
  while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT)); //ATTENDE CHE L'ACCELERATORE AES SIA IDLE
  reg = bitfield_bit32_write(0, \
    AES_CTRL_SHADOWED_MANUAL_OPERATION_BIT, true);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  reg = bitfield_bit32_write(0, \
    AES_TRIGGER_KEY_IV_DATA_IN_CLEAR_BIT, true);
  reg = bitfield_bit32_write(reg, \
    AES_TRIGGER_DATA_OUT_CLEAR_BIT, true);
  mmio_region_write32(aes, \
    AES_TRIGGER_REG_OFFSET, reg);
  while (!mmio_region_get_bit32(aes, \
    AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  reg = bitfield_field32_write(0, \
    AES_CTRL_SHADOWED_OPERATION_FIELD, \
    AES_CTRL_SHADOWED_OPERATION_MASK);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_MODE_FIELD, \
    AES_CTRL_SHADOWED_MODE_VALUE_AES_NONE);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_KEY_LEN_FIELD, \
    AES_CTRL_SHADOWED_KEY_LEN_MASK);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);

    // Initialize AES IP configurations
  while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  reg = bitfield_field32_write(0, \
      AES_CTRL_SHADOWED_OPERATION_FIELD, \
      AES_CTRL_SHADOWED_OPERATION_VALUE_AES_ENC);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_MODE_FIELD, \
    AES_CTRL_SHADOWED_MODE_VALUE_AES_CTR); //CBC al posto di CTR
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_KEY_LEN_FIELD, \
    AES_CTRL_SHADOWED_KEY_LEN_VALUE_AES_256);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_PRNG_RESEED_RATE_FIELD, \
    AES_CTRL_SHADOWED_PRNG_RESEED_RATE_VALUE_PER_64);
  reg = bitfield_bit32_write(reg, \
    AES_CTRL_SHADOWED_MANUAL_OPERATION_BIT, false);
  reg = bitfield_bit32_write(reg, \
    AES_CTRL_SHADOWED_SIDELOAD_BIT, false);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);

  // Initialize AES IP auxiliary configurations
  reg = bitfield_bit32_write(0, \
    AES_CTRL_AUX_SHADOWED_KEY_TOUCH_FORCES_RESEED_BIT, false);
  reg = bitfield_bit32_write(reg, \
    AES_CTRL_AUX_SHADOWED_FORCE_MASKS_BIT, false);
  mmio_region_write32(aes, \
    AES_CTRL_AUX_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_AUX_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_AUX_REGWEN_REG_OFFSET, true);


  // Initialize key shares correctly
  for (size_t i = 0; i < 8; i++) {
    mmio_region_write32(aes,
        _aes_get_keyreg(i),
        aes_key[i]);          // SHARE0 = FF
    mmio_region_write32(aes,
        _aes_get_keyreg(i + 8),
        0x00000000);         // SHARE1 = 0
  }

  reg = mmio_region_read32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET);
  reg = bitfield_field32_read(reg, AES_CTRL_SHADOWED_MODE_FIELD);
  if (reg != AES_CTRL_SHADOWED_MODE_VALUE_AES_ECB) {
      while(!mmio_region_get_bit32(aes, \
        AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
      for (size_t i=0; i<4; i++) {
          mmio_region_write32(aes, \
            _aes_get_ivreg(i), \
            aes_iv[i]);         //IV Parametro della funzione
      }
  }


}

uint32_t  AesTestIv[4] = {
          0x00000000, 0x00000000,
          0x00000000, 0xCACACACA
        };

uint32_t  AesTestKey[8] = {
  0x00000000, 0x00000000,
  0x00000000, 0xCACACACA,
  0x00000000, 0x00000000,
  0x00000000, 0xCACACACA,
};



int main(int argc, char **argv) {

  buffer2d.transfer_id = 0;

  //TODO: import astral_uart_init in opentitan/common 
  //WARNING: rom/silicon_creator/uart.h has been modified to support astral architecture

  astral_uart_init(50000000, 115200);

  //hashmap_init();
  hash_init(&ht);

  // int hm_ret = 0;
  // hm_ret = hashmap_push(0x12345678u, 10);
  // hm_ret == HM_OK ? printf("PUSH OK\r\n") : printf("PUSH-ERR :=) \r\n"); 
  // hm_ret = hashmap_push(0xABCDEF01u, 20);
  // hm_ret == HM_OK ? printf("PUSH OK\r\n") : printf("PUSH-ERR :=) \r\n"); 
  // hm_ret = hashmap_push(0x12345678u, 99);   // update
  // hm_ret == HM_UPDATED ? printf("PUSH UPDATE\r\n") : printf("PUSH-ERR :=) \r\n"); 

  // int value;
  // if (hashmap_get(0x12345678u, &value)) {
  //   printf("VALUE GETTATO : %d\r\n", value);
  //     /* value == 99 */
  // }

  // hm_ret = hashmap_pop(0xABCDEF01u);
  // hm_ret == HM_TRUE ? printf("POP OK!\r\n") : printf("POP ERR\r\n");

  //aes_init(AesTestIv);


  //-----------PLIC-------------------------
  printf("OpenTitan🐯: PLIC set UP...\r\n");

  int volatile * plic_prio, * plic_en;
  int volatile * p_reg;
  uint32_t volatile a = 0;
  uint32_t volatile b = 0;
  
 
  unsigned val = 0xe0000001;        
  asm volatile("csrw mtvec, %0\n" : : "r"(val)); // move irq vector to SRAM base address
   
  unsigned val_1 = 0x00001808;      // Set global interrupt enable in ibex regs
  unsigned val_2 = 0x00000800;      // Set external interrupts

  asm volatile("csrw  mstatus, %0\n" : : "r"(val_1)); 
  asm volatile("csrw  mie, %0\n"     : : "r"(val_2));

  plic_prio  = (int *) 0xC800027C;  // Priority reg
  plic_en    = (int *) 0xC8002010;  // Enable reg

  *plic_prio  = 1;                   // Set mbox interrupt priority to 1
  *plic_en    = 0x80000000;          // Enable interrupt
  //-----------PLIC-------------------------


  mmio_region_t aes;
  aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);
  
 uint32_t AesTestIv[4] = {
    0x00000000, 0x00000000,
    0x00000000, 0xCACACACA
  };

   uint32_t AesTestKey[8] = {
    0x00000000, 0x00000000,
    0x00000000, 0xCACACACA,
    0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF
  };

  //AES setup
  aes_init(AesTestIv, AesTestKey);

  //---------------ENCRYPTION OF INT32_T MATRIX UTILITY----BEGIN----
 
  // uint32_t weight_matrix_encrypted[N_WORDS];
  // int32_t weight_matrix_decrypted[N_WORDS];
  // int32_t* weight_cast = (int32_t *) weight_matrix;

  // int count_aes = 0;
  // int count = 0;

  // for (uint32_t i=0; i<N_WORDS; i ++) {
  //     printf("PLAINTEXT[%d]: %X \r\n", i, weight_matrix[i]);
  //     mmio_region_write32(aes, _aes_get_datainreg(count_aes), weight_matrix[i]);
  //     count_aes++;

  //     if(count_aes == 4){
  //       while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
  //       printf("[ENCRYPTION MODE] plaintext encrypted!\r\n");

  //       for (size_t j = 0; j < 4; j++) {
  //       weight_matrix_encrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
  //       printf("CIPHERTEXT[%d]: %X \r\n", j + count, weight_matrix_encrypted[j + count]);

  //     }
  //       count += 4;
  //       count_aes = 0;
  //     }

  // }

  // printf("ENCRYPTED MATRIX: \r\n");

  // printf("static int32_t DeeployNetwork_RequantShiftadd_tensor[%d] = { ",N_WORDS);
  // for (int i = 0; i < N_WORDS ; i++){
  //   printf("0x%X, ", weight_matrix_encrypted[i]);
  //   if((i % 8) == 0)
  //     printf("\r\n");
  // }
  // printf("\r\n};\r\n");

  // printf("---------------\r\n");
  // //AES setup
  // aes_init(AesTestIv);
  // count_aes = 0;
  // count = 0;

  // // while(1);
  

  // for (uint32_t i=0; i<N_WORDS; i ++) {
  //     printf("CIPHERTEXT[%d]: %X \r\n", i, weight_matrix_encrypted[i]);
  //     mmio_region_write32(aes, _aes_get_datainreg(count_aes), weight_matrix_encrypted[i]);
  //     count_aes++;

  //     if(count_aes == 4){
  //       while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
  //       printf("[DECRYPTION MODE] ciphertext decrypted!\r\n");

  //       for (size_t j = 0; j < 4; j++) {
  //       weight_matrix_decrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
  //       printf("PLAINTEXT[%d]: %X \r\n", j + count, weight_matrix_decrypted[j + count]);

  //     }
  //       count += 4;
  //       count_aes = 0;
  //     }

  // }

  // printf("DECRYPTED MATRIX: \r\n");

  // printf("static int32_t DeeployNetwork_RequantShiftadd_tensor[%d] = { ",N_WORDS);
  // for (int i = 0; i < N_WORDS ; i++){
  //   printf("%x, ", weight_matrix_decrypted[i]);
  //   if((i % 8) == 0)
  //     printf("\r\n");
  // }
  // printf("\r\n};\r\n");




 //---------------ENCRYPTION OF INT32_T MATRIX UTILITY----END----

 //---------ENCRYPTION OF WEIGHT MATRIX UTILITY----BEGIN-----------


  //864 bytes == 216 4-bytes word
  // uint32_t weight_matrix_encrypted[N_WORDS];
  // uint32_t weight_matrix_decrypted[N_WORDS];
  
  // uint32_t* weight_cast = (uint32_t *) weight_matrix;
  // int count_aes = 0;
  // int count = 0;

  // for (uint32_t i=0; i<N_BYTES; i += 4) {
  //     // printf("PLAINTEXT[%d]: %X \r\n", i, from_int8(&weight_matrix[i]));
  //     mmio_region_write32(aes, _aes_get_datainreg(count_aes), from_int8(&weight_matrix[i]));
  //     count_aes++;

  //     if(count_aes == 4){
  //       while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
  //       // printf("[ENCRYPTION MODE] plaintext encrypted!\r\n");

  //       for (size_t j = 0; j < 4; j++) {
  //       weight_matrix_encrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
  //       // printf("CIPHERTEXT[%d]: %X \r\n", j + count, weight_matrix_encrypted[j + count]);

  //     }
  //       count += 4;
  //       count_aes = 0;
  //     }

  // }


  // printf("ENCRYPTED MATRIX: \r\n");

  // printf("static uint32_t weight_matrix[%d] = { ",N_WORDS);
  // for (int i = 0; i < N_WORDS ; i++){
  //   printf("0x%X, ", weight_matrix_encrypted[i]);
  //   if((i % 8) == 0)
  //     printf("\r\n");
  // }
  // printf("\r\n};\r\n");


  // printf("---------------\r\n");
  // //AES setup
  // aes_init(AesTestIv);
  // count_aes = 0;
  // count = 0;
  

  // for (uint32_t i=0; i<N_WORDS; i ++) {
  //     // printf("CIPHERTEXT[%d]: %X \r\n", i, weight_matrix_encrypted[i]);
  //     mmio_region_write32(aes, _aes_get_datainreg(count_aes), weight_matrix_encrypted[i]);
  //     count_aes++;

  //     if(count_aes == 4){
  //       while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
  //       // printf("[DECRYPTION MODE] ciphertext decrypted!\r\n");

  //       for (size_t j = 0; j < 4; j++) {
  //       weight_matrix_decrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
  //       // printf("PLAINTEXT[%d]: %X \r\n", j + count, weight_matrix_decrypted[j + count]);

  //     }
  //       count += 4;
  //       count_aes = 0;
  //     }

  // }

  // printf("DECRYPTED MATRIX: \r\n");

  // printf("static uint32_t decrypted_weight_matrix[%d] = { ",N_WORDS);
  // for (int i = 0; i < N_WORDS ; i++){
  //   printf("0x%X, ", weight_matrix_decrypted[i]);
  //   if((i % 8) == 0)
  //     printf("\r\n");
  // }
  // printf("\r\n};\r\n");


  while(1){
      // printf("OpenTitan🐯: Going wfi...\r\n");
      asm volatile("fence rw,rw" ::: "memory");
      asm volatile("wfi" ::: "memory");
      asm volatile("fence rw,rw" ::: "memory");
  }


  return 0;
}

static volatile int8_t *pointer = 0;

__attribute__((noinline))
void delay_nop(int N)
{
    for (volatile int i = 0; i < N; i++) {
        asm volatile("nop");
    }
}

void external_irq_handler(void) {

  uint32_t volatile * tcdm = (uint32_t *) TCDM_BASE;
  uint32_t iid = *PLIC_CLAIM_COMPLETE;
  if (iid == 0) {
    return;
  }

  if(iid == 159){

      memory_transfer_operation_t *cl_task;
      int next;
    
      mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));  
      mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));

      uint32_t letter0 = 0x0;   //struct addr
      uint32_t letter1 = 0x0;   //type transfer

      mailbox_read(1, &letter0, &letter1);

      // debug_print_transfer(letter0,letter1);

      if(letter1 & INIT_MASK){
        if(letter1 & CLEAR_MASK){
          printf("[OT] Clearing hashmap...\r\n");
          //hashmap_init();
          goto end_handler;
        }
        printf("[OT] Hi! I am initializing, letter0 = %x, letter1 = %x\r\n",letter0,letter1);
        goto end_handler;
      }

      cl_task = (memory_transfer_operation_t *) letter0;


      if(cl_task->src < 0x50000000 ){
        cl_task->src += CLUSTER_SPM_BASE_ADDR;
      }else if (cl_task->dst < 0x50000000){
        cl_task->dst += 0x50000000;
      }

      mmio_region_t aes;
      aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);
      //cl_task->size => n. of bytes

      uint32_t cluster_father = 0x0;
      if(letter1 & SECURE_MASK){
        hash_value_t v;
        hash_key_t k;

        if(letter1 & OPERATION_MASK){
          //decrypt
          
          k.addr = (uint32_t) cl_task->src;
          

          if(hash_lookup(&ht, &k, &v)){


              printf("Found addr: %X\r\n", k.addr);
              AesTestKey[0]= v.key[0];
              AesTestKey[1]= v.key[1];
              AesTestKey[2]= v.key[2];
              AesTestKey[3]= v.key[3];
              AesTestKey[4]= v.key[4];
              AesTestKey[5]= v.key[5];
              AesTestKey[6]= v.key[6];
              AesTestKey[7]= v.key[7];

              AesTestIv[0]= v.iv[0];
              AesTestIv[1]= v.iv[1];
              AesTestIv[2]= v.iv[2];
              AesTestIv[3]= v.iv[3];
            
            
          }else{

            if(letter1 & WEIGHT_MASK){

              AesTestKey[0]= 0xFFFFFFFF;
              AesTestKey[1]= 0xFFFFFFFF;
              AesTestKey[2]= 0xFFFFFFFF;
              AesTestKey[3]= 0xFFFFFFFF;
              AesTestKey[4]= 0xFFFFFFFF;
              AesTestKey[5]= 0xFFFFFFFF;
              AesTestKey[6]= 0xFFFFFFFF;
              AesTestKey[7]= 0xFFFFFFFF;        

              AesTestIv[0]= 0x0;
              AesTestIv[1]= 0x0;
              AesTestIv[2]= 0x0;
              AesTestIv[3]= 0xCACACACA;

              //push destination + size perchè al ciclo successivo accedo a quello 
              k.addr = (uint32_t) cl_task->dst + (uint32_t) cl_task->size;

              hash_insert(&ht, &k, v);


            }else{
            printf("ERR!!!!!!!!\r\n");
            }
          }

        }else{
          printf("Hey, new encryption!\r\n");
          k.addr = (uint32_t) cl_task->dst;          

          if(hash_lookup(&ht, &k, &v)){
            printf("HEY , sto riutilizzando");
          }else{

            v.key[0] = 0x0;
            v.key[1] = 0x0;
            v.key[2] = 0x0;
            v.key[3] = (uint32_t) cl_task->src;
            v.key[4] = 0x0;
            v.key[5] = (uint32_t) cl_task->dst;
            v.key[6] = 0x0;
            v.key[7] = (uint32_t) cl_task->src;

            v.iv[0] = 0x0;
            v.iv[1] = (uint32_t) cl_task->dst;
            v.iv[2] = 0x0;
            v.iv[3] = (uint32_t) cl_task->src;
            hash_insert(&ht, &k, v);

            AesTestKey[0] = 0x0;
            AesTestKey[1] = 0x0;
            AesTestKey[2] = 0x0;
            AesTestKey[3] = (uint32_t) cl_task->src;
            AesTestKey[4] = 0x0;
            AesTestKey[5] = (uint32_t) cl_task->dst;
            AesTestKey[6] = 0x0;
            AesTestKey[7] = (uint32_t) cl_task->src;

            AesTestIv[0] = 0x0;
            AesTestIv[1] = (uint32_t) cl_task->dst;
            AesTestIv[2] = 0x0;
            AesTestIv[3] = (uint32_t) cl_task->src;

            printf("PUSHING IV : %X %X %X %X\r\n", AesTestIv[0],AesTestIv[1],AesTestIv[2],AesTestIv[3]);
            printf("PUSHING KEY : %X %X %X %X %X %X %X %X \r\n", AesTestKey[0],AesTestKey[1],AesTestKey[2],AesTestKey[3],AesTestKey[4],AesTestKey[5],AesTestKey[6],AesTestKey[7]);
            delay_nop(50);
            printf("\r\n");

          }
          
        }
        }
      


      if(((letter1 & SECURE_MASK) && !(letter1 & GEOMETRY_MASK))){


        printf("SECURE 1D\r\n");


          uint32_t updated_src = (uint32_t) TCDM_BASE;

          uint32_t mod = ((uint32_t) cl_task->src - (uint32_t) cluster_father) % 16;
          uint32_t aligned_src = (uint32_t) cl_task->src;
          uint32_t aligned_size = cl_task->size;
          if(mod != 0){
            aligned_src = (uint32_t) cl_task->src - mod;
            aligned_size += mod;
            updated_src += mod;
          }

          //check di alignment per end_address (src+size)
          //se l'end address è in mezzo a un pacchetto da 16 byte, mi sposto avanti
          //per allinearlo a 16 byte
          bool misaligned_end = false;
          mod = (((uint32_t) cl_task->src + (uint32_t) cl_task->size) - (uint32_t) cluster_father) % 16;
          if(mod != 0){
            aligned_size += 16 - mod;
            misaligned_end = true;
          }

          //AES INIT with computed IV
          uint32_t count_iv = (aligned_src - cluster_father) / 16;
          //add_units_128(AesTestIv, count_iv);
          add_u128_leword_visual(AesTestIv, count_iv);

          aes_init(AesTestIv, AesTestKey);
          printf("Initializing AES with IV : %X %X %X %X\r\n", AesTestIv[0],AesTestIv[1],AesTestIv[2],AesTestIv[3]);
          printf("Initializing AES with KEY : %X %X %X %X %X %X %X %X\r\n", AesTestKey[0],AesTestKey[1],AesTestKey[2],AesTestKey[3],AesTestKey[4],AesTestKey[5],AesTestKey[6],AesTestKey[7]);
          
          printf("cl_father = %x \r\n",cluster_father);
          printf("cl_task->transfer_id = %x\r\n", cl_task->transfer_id);
          printf("misaligned end ? %d\r\n", misaligned_end);
          printf("aligned_size = %d\r\n", aligned_size);
          printf("cl_task->size = %d\r\n", cl_task->size);
          printf("aligned_src = %x\r\n", aligned_src);
          printf("updated_src = %x\r\n", updated_src);
          printf("cl_task->src = %x\r\n", cl_task->src);
          printf("cl_task->dst = %x\r\n", cl_task->dst);
          

          //effettuo il trasferimento con source e size aggiornati
          int buf = idma_issue_1d(aligned_src,(uint32_t) TCDM_BASE, aligned_size);
          wait_for_idma_eot(buf);

          // for(int i = 0; i < cl_task->size / 4; i++){
          //   printf("src[%d] = %x, dst[%d] = %x\r\n",i,((uint32_t *)aligned_src)[i],i,tcdm[i*4]);
          // }

          uint32_t count = 0;
          uint32_t cur ;
          for (uint32_t i=0; i < (aligned_size/4); i+=4) {
              mmio_region_write32(aes, _aes_get_datainreg(0), tcdm[i*4]); 
              mmio_region_write32(aes, _aes_get_datainreg(1), tcdm[(i+1)*4]);
              mmio_region_write32(aes, _aes_get_datainreg(2), tcdm[(i+2)*4]);
              mmio_region_write32(aes, _aes_get_datainreg(3), tcdm[(i+3)*4]);
            
              while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
              for (size_t j = 0; j < 4; j++) {
                tcdm[(j + count)*4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
                cur = tcdm[j + count];
                //printf("CUR = %x \r\n",tcdm[(j + count)*4]);


              }
                count += 4;
          }

          printf("\r\n");

          int buff;
          



          buff = idma_issue_1d((uint32_t) updated_src, (uint32_t) cl_task->dst, (cl_task->size));

          wait_for_idma_eot(buff);


          if(cl_task->transfer_id == 0x74d0f714){

            printf("MATRICE COMPLETA LESGO\r\n");
            int rows = 16;
            int columns = 128;
            printf("Rows = %d, Coolumns = %d\r\n",rows,columns);
            // uint32_t cur22=0;
              for(int i = 0; i < rows; i++){
                for(int j = 0; j < columns; j++){
                  printf("MAT[%d] = %x\t",i*columns + j,((uint8_t *)cl_task->dst)[((i*columns)+j)]);

                }
                printf("\r\n");
              }

          }



      }else{
          if(!(letter1 & GEOMETRY_MASK)){
            printf("NON SICURO\r\n");
            // printf("Transferring transfer_id : %x\r\n", cl_task->transfer_id);
            next = idma_issue_1d((uint32_t) cl_task->src, (uint32_t) cl_task->dst, (uint32_t) cl_task->size);
            wait_for_idma_eot(next);
          }

      }

      

      if(letter1 & GEOMETRY_MASK){
        if((letter1 & SECURE_MASK)){



          printf("SECURE 2D\r\n");
          printf("current transfer id = %x cl_task->id = %x\r\n",buffer2d.transfer_id,cl_task->transfer_id);
          //Aes key e Iv ci sono
          //father anche


          
          if(buffer2d.transfer_id != cl_task->transfer_id){
              printf("2D BUFFER INIT!!!!!!!!!!! \r\n");
              printf("repetitions: %d\r\n", cl_task->repetitions);
              printf("stride: %d\r\n", cl_task->dst_stride);

              buffer2d.size_total = (uint32_t) cl_task->dst_stride * cl_task->repetitions;

              printf("size_total: %d\r\n", buffer2d.size_total);            
              buffer2d.size_partial = (uint32_t) 0;
              buffer2d.transfer_id = (uint32_t) cl_task->transfer_id;
              //buffer2d.start = (uint32_t ) (0x50200000 - buffer2d.size_total); 
              // buffer2d.start = (uint32_t ) (0x50100000); 
              buffer2d.start = (uint32_t ) (0x80070000); 

              buffer2d.dst = (uint32_t) cl_task->dst;
              printf("COMPUTING 2D BUFFER START @ %x\r\n", buffer2d.start);

              //  printf("VS CLUSTER:\r\n\r\n");
              //   for(int i = 0; i < buffer2d.size_total/4 ; i++){
              // printf("%x ",((uint32_t *)cl_task->src)[i]);
              // if(i != 0 && i % 16 == 0){
              //   printf("\r\n");
              // }
            }

          else{
              printf("Size 1d : %d\r\n",cl_task->size_1d);
              printf("repetitions: %d\r\n", cl_task->repetitions);
              printf("stride: %d\r\n", cl_task->dst_stride);
              printf("buffer2d start = %x\r\n",buffer2d.start);
              printf("buffer2d.dst  = %x\r\n",buffer2d.dst);
              printf("PARTIAL SIZE (already buffered) = %d\r\n",buffer2d.size_partial);
          }

          printf("TILE BEGIN\r\n");

          for(int i = 0; i < cl_task->repetitions ; i++){
            for(int j = 0 ; j < cl_task->size_1d; j++){
              printf("@%x= %x \t", &((uint8_t *)cl_task->src)[(i * cl_task->size_1d) + j], ((uint8_t *)cl_task->src)[(i * cl_task->size_1d) + j]);
            }
            printf("\r\n");
          }

          printf("TILE END-------\r\n");
          issue_idma_2d_emulated_ext_strided((uint32_t) cl_task->src, 
          (uint32_t) buffer2d.start, 
          (uint32_t) cl_task->size_1d, 
          (uint32_t) cl_task->dst_stride, 
          (uint32_t) cl_task->repetitions);


          buffer2d.start += (uint32_t) cl_task->size_1d;
          buffer2d.size_partial += cl_task->size_1d * cl_task->repetitions;

          if(buffer2d.size_total == buffer2d.size_partial){
          
            printf("2D TRANSFER END, STARTING ENCRYPTION...\r\n");
            //CIFRA/DECIFRA e TRASFERISCI IN DST (cluster/l2)
            // AesTestIv[0]= 0x0;
            // AesTestIv[1]= 0x0;
            // AesTestIv[2]= 0x0;
            // AesTestIv[3]= 0xCACACACA;

            aes_init(AesTestIv, AesTestKey);
            printf("Initializing AES with IV : %X %X %X %X\r\n", AesTestIv[0],AesTestIv[1],AesTestIv[2],AesTestIv[3]);
            printf("Initializing AES with KEY : %X %X %X %X %X %X %X %X\r\n", AesTestKey[0],AesTestKey[1],AesTestKey[2],AesTestKey[3],AesTestKey[4],AesTestKey[5],AesTestKey[6],AesTestKey[7]);
          


          // uint32_t volatile * start_addr = (uint32_t *) (0x50100000); 
          uint32_t volatile * start_addr = (uint32_t *) (0x80070000); 

          printf("MATRICE COMPLETA LESGO\r\n");
          int rows = cl_task->repetitions;
          int columns = (buffer2d.size_total) / cl_task->repetitions;
          printf("Rows = %d, Coolumns = %d\r\n",rows,columns);
          // uint32_t cur22=0;
            for(int i = 0; i < rows; i++){
              for(int j = 0; j < columns; j++){
                printf("MAT[%d] = %x\t",i*columns + j,((uint8_t *)start_addr)[((i*columns)+j)]);

              }
              printf("\r\n");
            }
          
          printf("STARTING AES OPERATIONS @ %x\r\n", start_addr);
          uint32_t count = 0;
          uint32_t cur;

          for (uint32_t i=0; i < (buffer2d.size_total/4); i+=4) {

            // // printf("ENCRYPTING PAYLOAD: %x %x %x %x \r\n", start_addr[i*4], start_addr[(i+1)*4], start_addr[(i+2)*4], start_addr[(i+3)*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(0), start_addr[i*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(1), start_addr[(i+1)*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(2), start_addr[(i+2)*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(3), start_addr[(i+3)*4]);

            //L1 version, just for the sake of trying without that faulty tcdm
            printf("ENCRYPTING PAYLOAD: %x %x %x %x \r\n", start_addr[i], start_addr[(i+1)], start_addr[(i+2)], start_addr[(i+3)]);
            mmio_region_write32(aes, _aes_get_datainreg(0), start_addr[i]);
            mmio_region_write32(aes, _aes_get_datainreg(1), start_addr[(i+1)]);
            mmio_region_write32(aes, _aes_get_datainreg(2), start_addr[(i+2)]);
            mmio_region_write32(aes, _aes_get_datainreg(3), start_addr[(i+3)]);

          
            while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
            for (size_t j = 0; j < 4; j++) {
              tcdm[(j + count)*4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
              cur = tcdm[j + count];
              printf("CUR: %x\r\n", tcdm[(j + count)*4]);

            }
              count += 4;
          }

          printf("Encrypted payload\r\n");

          for(int i = 0; i < buffer2d.size_total/4 ; i++){
            printf("%x, ",tcdm[i*4]);
            if(i != 0 && i % 16 == 0){
              printf("\r\n");
            }
          }

          printf("DONE ENCRYPTING, MOVING DATA @ %x\r\n",buffer2d.dst);


            //next = idma_issue_1d((uint32_t) start_addr, (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            next = idma_issue_1d((uint32_t) TCDM_BASE, (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            
            //next = idma_issue_1d((uint32_t) (uint32_t *) (0x80020000 - buffer2d.size_total), (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            wait_for_idma_eot(next);        
            
            buffer2d.size_total = 0;
            buffer2d.transfer_id = 0;
            buffer2d.start = 0;
            buffer2d.size_partial = 0;
            buffer2d.dst = 0;
            

          }

        }else{
          printf("NON-SECURE 2D\r\n");
          printf("cl_task->src = %x\r\n", cl_task->src);
          printf("cl_task->dst = %x\r\n", cl_task->dst);
          printf("cl_task->size_1d = %d\r\n", cl_task->size_1d);
          printf("cl_task->dst_stride = %d\r\n", cl_task->dst_stride);
          printf("cl_task->repetitions = %d\r\n\r\n", cl_task->repetitions);

          issue_idma_2d_emulated_ext_strided((uint32_t) cl_task->src, 
                              (uint32_t) cl_task->dst, 
                              (uint32_t) cl_task->size_1d, 
                              (uint32_t) cl_task->dst_stride, 
                              (uint32_t) cl_task->repetitions);
        }

        // if(*pointer == 0){
        //   pointer =(int8_t *) cl_task->dst;
        // }
        // else{

        // printf("MATRICE COMPLETA LESGO\r\n");
        //     int rows = cl_task->repetitions;
        //     int columns = (cl_task->dst_stride * cl_task->repetitions) / cl_task->repetitions;
        //     printf("Rows = %d, Coolumns = %d\r\n",rows,columns);
        //     uint32_t cur22=0;
        //       for(int i = 0; i < rows; i++){
        //         for(int j = 0; j < columns; j++){
        //           printf("MAT[%d] = %x\t",i*columns + j,((uint8_t *)pointer)[((i*columns)+j)]);

        //         }
        //         printf("\r\n");
        //       }
        // }

      }
    

end_handler:
      //triggering cluster EU
      uint32_t value = (uint32_t) 0x1;                                        //Cluster coreSet mask (0x1 = core0)
      uint32_t* eu_addr = (uint32_t *) eu_evt_trig_cluster_addr(IDMA_EVENT);  //Computing eu doorbell address
      
      //ringing EU
      *eu_addr = value;
  
    }
    *PLIC_CLAIM_COMPLETE = iid;
    return;
  
}







