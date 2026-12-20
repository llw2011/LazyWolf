package engine

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestWarningLogBoundedNewestFirstAndSnapshotIndependent(t *testing.T) {
	var log warningLog
	for i := 0; i < maxRateWarnings+4; i++ {
		log.add(RateWarning{At: time.Unix(int64(i), 0), DeviceName: fmt.Sprint(i), ServiceName: "service"})
	}
	got := log.snapshot()
	if len(got) != maxRateWarnings || got[0].DeviceName != "35" || got[len(got)-1].DeviceName != "4" {
		t.Fatalf("unexpected bounded history: %+v", got)
	}
	got[0].DeviceName = "changed"
	if log.snapshot()[0].DeviceName != "35" {
		t.Fatal("snapshot shared mutable storage")
	}
}

func TestWarningLogConcurrentReadAndWrite(t *testing.T) {
	var log warningLog
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				log.add(RateWarning{DeviceName: fmt.Sprint(n), ServiceName: "service"})
				if len(log.snapshot()) > maxRateWarnings {
					t.Error("history exceeded limit")
				}
			}
		}(i)
	}
	wg.Wait()
	if len(log.snapshot()) != maxRateWarnings {
		t.Fatal("wrong final length")
	}
}

func TestWarningSubscribersAreBoundedAndSlowReadersNeverBlock(t *testing.T) {
	var log warningLog
	var cancels []func()
	for i := 0; i < maxWarningSubscribers; i++ {
		ch, cancel := log.subscribe()
		if ch == nil {
			t.Fatal("subscription refused before capacity")
		}
		cancels = append(cancels, cancel)
	}
	if ch, _ := log.subscribe(); ch != nil {
		t.Fatal("capacity exceeded")
	}
	finished := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			log.add(RateWarning{DeviceName: "d"})
		}
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("slow subscriber blocked writer")
	}
	for _, cancel := range cancels {
		cancel()
		cancel()
	}
	ch, cancel := log.subscribe()
	if ch == nil {
		t.Fatal("subscription not released")
	}
	cancel()
}

func TestWarningSubscriberConcurrentUnsubscribeAndPublish(t *testing.T) {
	var log warningLog
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_, cancel := log.subscribe()
				log.add(RateWarning{DeviceName: "d"})
				cancel()
			}
		}()
	}
	wg.Wait()
	if len(log.subs) != 0 {
		t.Fatal("subscription leaked")
	}
}
