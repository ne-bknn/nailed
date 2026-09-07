module github.com/ne-bknn/nailed/windows

go 1.26.4

require (
	github.com/ne-bknn/nailed/enroll v0.0.0
	golang.org/x/crypto v0.55.0
	golang.org/x/sys v0.47.0
	hegel.dev/go/hegel v0.6.33
)

require github.com/ebitengine/purego v0.11.0-alpha.6.0.20260707033313-5f49e7c49322 // indirect

replace github.com/ne-bknn/nailed/enroll => ../enroll
