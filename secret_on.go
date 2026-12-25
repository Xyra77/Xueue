//go:build goexperiment.runtimesecret

package xueue

import "runtime/secret"

// SecretErasure: true bila dibangun dengan GOEXPERIMENT=runtimesecret. Pada build ini penurunan kunci,
// ratchet, dan worker kripto dijalankan di dalam runtime/secret.Do: register dan stack yang dipakai dihapus
// sebelum Do selesai, dan alokasi heap di dalamnya (termasuk milik pustaka standar seperti jadwal kunci AES
// dan buffer HMAC) dihapus begitu GC melepasnya. Penuh hanya di linux/amd64 dan linux/arm64.
const SecretErasure = true

func secretDo(f func()) { secret.Do(f) }
