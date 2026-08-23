module github.com/ne-bknn/nailed/linux

go 1.26.4

require (
	github.com/foxboron/go-tpm-keyfiles v0.0.0-20260427185012-515ba073c4c1
	github.com/google/go-tpm v0.9.9-0.20260124013517-8f8f42cba0de
	github.com/google/go-tpm-tools v0.4.9
)

require (
	github.com/ne-bknn/nailed/enroll v0.0.0
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/term v0.45.0
)

replace github.com/ne-bknn/nailed/enroll => ../enroll
