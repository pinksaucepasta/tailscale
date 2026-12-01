// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"testing"
	"time"
)

// A rebind that installs a blockForeverConn closes the previous one, so a reader blocked in it moves to the new
// conn and returns when that is closed: before, the old conn stayed open and its reader blocked forever, which
// held up wireguard-go's BindClose and Device.Close.
func TestBlockForeverReplaceReleasesReader(t *testing.T) {
	var c RebindingUDPConn
	c.mu.Lock()
	c.setConnLocked(newBlockForeverConn(), "", nil)
	c.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, _, err := c.readFromWithInitPconn(*c.pconnAtomic.Load(), make([]byte, 1))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond) // the reader is blocked in the first conn
	c.mu.Lock()
	c.replaceWithBlockForeverLocked(nil)
	c.mu.Unlock()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read returned no error after close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reader blocked in the replaced conn after Close")
	}
}
