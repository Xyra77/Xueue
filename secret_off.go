//go:build !goexperiment.runtimesecret

package xueue

// SecretErasure: false pada build biasa. Bangun dengan GOEXPERIMENT=runtimesecret untuk penghapusan
// register, stack, dan heap oleh runtime/secret (lihat secret_on.go).
const SecretErasure = false

func secretDo(f func()) { f() }
