package engine

import "context"

// DefaultJobs limits simultaneous scanner processes in one scan.
const DefaultJobs = 2

// ScanOptions controls the resources and network access of project scanners.
type ScanOptions struct {
	Offline bool
	History bool
	Jobs    int
}

type scanOptionsKey struct{}

func WithScanOptions(ctx context.Context, opts ScanOptions) context.Context {
	return context.WithValue(ctx, scanOptionsKey{}, opts)
}

func ScanOptionsFrom(ctx context.Context) ScanOptions {
	opts, _ := ctx.Value(scanOptionsKey{}).(ScanOptions)
	if opts.Jobs <= 0 {
		opts.Jobs = DefaultJobs
	}
	return opts
}
