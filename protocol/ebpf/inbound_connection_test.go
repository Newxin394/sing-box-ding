//go:build with_ebpf && (linux || android)

package ebpf

import "testing"

func TestShouldRecoverConnectedUDPOriginal(t *testing.T) {
	tests := []struct {
		name        string
		cleanupMode string
		storageMode string
		want        bool
	}{
		{name: "fallback cleanup and LRU storage", cleanupMode: "lru_fallback", storageMode: "lru", want: true},
		{name: "socket release cleanup", cleanupMode: "socket_release", storageMode: "lru", want: false},
		{name: "socket storage", cleanupMode: "lru_fallback", storageMode: "socket_storage", want: false},
		{name: "socket release and socket storage", cleanupMode: "socket_release", storageMode: "socket_storage", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldRecoverConnectedUDPOriginal(test.cleanupMode, test.storageMode); got != test.want {
				t.Fatalf("shouldRecoverConnectedUDPOriginal(%q, %q) = %t, want %t", test.cleanupMode, test.storageMode, got, test.want)
			}
		})
	}
}
