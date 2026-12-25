.PHONY: speed be build test race fuzz bench cover analyze bound ct gen nol build-secret test-secret memscan neural formal dlscan
build:   ; go build -o xueue ./cmd/xueue
build-secret: ; GOEXPERIMENT=runtimesecret go build -o xueue ./cmd/xueue   # disarankan di linux/amd64 dan linux/arm64
neural:       ; ./tools/neural_run.sh   # serangan neural distinguisher (python3 + numpy); N=200000 make neural untuk uji cepat
formal:       ; sh formal/check.sh   # analisis formal XCH1 (butuh proverif)
dlscan:       ; go run ./cmd/xueueanalyze -target ae2inv -r 4,5,6 -samples 1048576 dlscan   # differential-linear menyeluruh (~10 menit, 2 core)
nol:          ; cd nol && go vet ./... && go test -count=1 ./...   # arsip NOL (modul terpisah)
test-secret:  ; GOEXPERIMENT=runtimesecret go test -count=1 ./...
memscan:      ; XUEUE_MEMSCAN=1 go test -count=1 -run TestMemScan -v . ; XUEUE_MEMSCAN=1 GOEXPERIMENT=runtimesecret go test -count=1 -run TestMemScan -v .
test:    ; go vet ./... && go test -count=1 ./...
race:    ; CGO_ENABLED=1 go test -race -count=1 ./...   # butuh gcc (hanya untuk detektor race)
fuzz:    ; for f in FuzzSealOpen FuzzAE2 FuzzDecryptStream FuzzLegacyNOL2 FuzzParseAndVerify FuzzOpenFormats FuzzSecureOpen FuzzChannelServerHandshake FuzzStdOpen FuzzChannelRecords FuzzTimeLockHeader FuzzDeniableOpen; do go test -run xxx -fuzz "^$$f$$" -fuzztime 30s . || exit 1; done
bench:   ; go test -run xxx -bench . -benchtime 1s .
cover:   ; go test -count=1 -cover .
analyze: ; go run ./cmd/xueueanalyze all
bound:   ; go run ./cmd/xueueanalyze -k 5 bound
ct:      ; go run ./cmd/xueueanalyze ct
gen:     ; python3 tools/gen_go.py && gofmt -w perm_gen.go kat_test.go kat3_test.go kat_secure_test.go kat_channel_test.go   # butuh python3 + paket cryptography
be:      ; XUEUE_EXEC=qemu-s390x GOARCH=s390x go test -exec qemu-s390x -count=1 ./...   # big-endian, butuh qemu-user
speed:   ; go test -run xxx -bench 'Stream|Secure|LegacyNOL2|TreeHash|Hash8M|Seal[12]_64K|ChannelThroughput' -benchtime 2s .
