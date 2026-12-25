.PHONY: speed be build test race fuzz bench cover analyze bound ct gen
build:   ; go build -o nol ./cmd/nol
test:    ; go vet ./... && go test -count=1 ./...
race:    ; CGO_ENABLED=1 go test -race -count=1 ./...   # butuh gcc (hanya untuk detektor race)
fuzz:    ; go test -run xxx -fuzz FuzzSealOpen -fuzztime 30s . && go test -run xxx -fuzz FuzzDecryptStream -fuzztime 30s . && go test -run xxx -fuzz FuzzParseAndVerify -fuzztime 30s . && go test -run xxx -fuzz FuzzAE2 -fuzztime 30s . && go test -run xxx -fuzz FuzzDecryptStream3 -fuzztime 30s .
bench:   ; go test -run xxx -bench . -benchtime 1s .
cover:   ; go test -count=1 -cover .
analyze: ; go run ./cmd/nolanalyze all
bound:   ; go run ./cmd/nolanalyze -k 5 bound
ct:      ; go run ./cmd/nolanalyze ct
gen:     ; python3 tools/gen_go.py && gofmt -w perm_gen.go kat_test.go kat3_test.go   # bangkitkan ulang kode dari referensi Python
be:      ; NOL_EXEC=qemu-s390x GOARCH=s390x go test -exec qemu-s390x -count=1 ./...   # big-endian, butuh qemu-user
speed:   ; go test -run xxx -bench 'Stream3|Stream2|TreeHash|Hash8M|Seal[12]_64K' -benchtime 2s .
