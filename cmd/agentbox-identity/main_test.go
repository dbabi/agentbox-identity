package main

import "testing"

func TestLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:18180", "[::1]:18180"} {
		if err := loopbackOnly(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:18180", ":18180", "localhost:18180", "10.0.0.1:18180", "127.0.0.1"} {
		if err := loopbackOnly(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
