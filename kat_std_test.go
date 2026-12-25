// Kode ini DIBANGKITKAN oleh tools/gen_go.py dari tools/xueue_std.py dan argon2-cffi. Jangan diedit manual.

package xueue

type argonKAT struct {
	pw, salt, t, m, p, n, seed int
	tag                        string
}

// Argon2id tanpa secret/ad, dari argon2-cffi (implementasi C resmi). pw = katBytes(pw, seed), salt = katBytes(salt, seed+1).
var argonKATs = []argonKAT{
	{8, 16, 1, 32, 1, 32, 300, "1594bcb42ca6c32909ec85fa279c4c187c9f85e122f633238de80aadfa217261"},
	{13, 16, 2, 64, 2, 32, 302, "64a75f060e7878ae8a34dcaa08aa76d68b8414c2d298087c0f40315d6ca79de0"},
	{32, 16, 3, 100, 3, 64, 304, "5aa04682b331d140057914256d8bdbf16b5555c1be14f9405b4bfb1e15b9f658950b66201d502a2c847c88659120f17979a8682a438c40bc70e950ca00005f31"},
	{5, 8, 1, 64, 4, 80, 306, "1b77ff936f58a7cb81bb4c6eca2d9061f63b11367eb3829da9286e2ec26eb1f0c53ef56b9d2262f5354cdbcd1d39712cc1467ac6e430969a5ee715f39dfe85b3da8e2d182688ea0182e2b16f245cef88"},
	{20, 32, 2, 256, 1, 16, 308, "c95939575311465f43c4ddc2e25905b9"},
	{0, 16, 1, 24, 3, 128, 310, "d10f18fa2d67806b8a0e95677f60d6e757aa901f4166cf0775496448aca259f97644d49729ea91f4836d35a50a45b9dd3783ebf2f8fa7a5ff86911eed863ae0d35bb316b00c10e98d734408cd43462adc2f3e47577214db986e4f6b8674f5b1085dd61a99cca8f4aa2c0ea1ccfde39aaffc44ffdc67b22b58e9fce50eed98361"},
}

type stdKAT struct {
	level, log2c, flags, n int
	ad                     bool
	total                  int
	sha                    string
}

// XUE3: master = katBytes(32, 201), salt = katBytes(32, 202), data = katBytes(n, 203), AD = ["a", "bc"] bila ad.
var stdKATs = []stdKAT{
	{3, 10, 0, 3000, false, 3140, "c9dfd868d288fddd729865fe63202d5608c3078326b68bf44416b6b3a7c3e645"},
	{1, 10, 0, 0, false, 100, "d750d027ce07c8a0f07d68abbe0ef15b22866ad4263dfdbd1cd8510fc6ea5e37"},
	{5, 10, 1, 2500, true, 2688, "fe14b8aed0fa4d24c9c4924ba70d2d64df491dcff5022cce0451188547f6ce0e"},
	{4, 10, 4, 4000, true, 4288, "502b854b5a9b237cb5939c11307ee4780178abc6c5e7acd440a4055d61113489"},
	{6, 11, 4, 9000, true, 9536, "c62bf722142b339e030d4397cf986b81ea79d4771757c294a38ab769f132f333"},
	{2, 12, 5, 100, false, 640, "3501e9199b6a9479e200647c5ac32fc7fa04a53374d4e60fd8e0fc99d0b125f8"},
	{3, 10, 0, 1020, false, 1140, "5e7b6d9b64c43d809ce2320103610f8955c8e144e67b6cd29375ab830ae47052"},
	{3, 10, 0, 2040, true, 2180, "50876a05fffb47bf86a4653a5531d48e7f2c0e53917bebadb9e9ef1afc43ac56"},
}

// XUE3 password "kata sandi uji", Argon2id t=2, 64 KiB, p=2, data = katBytes(777, 203), level 3, log2c 10.
var stdPwKAT = struct {
	total int
	sha   string
}{877, "109f4a0dd44c6eb471395f23fa66927a8267dd2cd2c82adfc23a836a62eba2b9"}
