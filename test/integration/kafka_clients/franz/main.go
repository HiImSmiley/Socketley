// franz: test_stream_clients.sh's franz-go client (github.com/twmb/franz-go).
//
//	franz rw <brokers> <topic>                 produce r1..r20 to partition 0, then read them back, a line each
//	franz group <brokers> <topic> <group> <n>  a group member from the earliest offset: the first n values, a line each
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }

func main() {
	if len(os.Args) < 4 {
		die("usage: franz rw <brokers> <topic> | franz group <brokers> <topic> <group> <n>")
	}
	brokers, topic := strings.Split(os.Args[2], ","), os.Args[3]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch os.Args[1] {
	case "rw":
		p, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.RecordPartitioner(kgo.ManualPartitioner()))
		if err != nil {
			die("client: %v", err)
		}
		for i := 1; i <= 20; i++ {
			r := &kgo.Record{Topic: topic, Partition: 0, Value: []byte(fmt.Sprintf("r%d", i))}
			if err := p.ProduceSync(ctx, r).FirstErr(); err != nil {
				die("produce: %v", err)
			}
		}
		p.Close()
		c, err := kgo.NewClient(kgo.SeedBrokers(brokers...),
			kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{topic: {0: kgo.NewOffset().AtStart()}}))
		if err != nil {
			die("client: %v", err)
		}
		defer c.Close()
		for got := 0; got < 20; {
			fs := c.PollFetches(ctx)
			if err := ctx.Err(); err != nil {
				die("consume: %v after %d", err, got)
			}
			fs.EachRecord(func(r *kgo.Record) { fmt.Println(string(r.Value)); got++ })
		}
	case "group":
		if len(os.Args) < 6 {
			die("usage: franz group <brokers> <topic> <group> <n>")
		}
		n, _ := strconv.Atoi(os.Args[5])
		c, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.ConsumerGroup(os.Args[4]), kgo.ConsumeTopics(topic),
			kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
		if err != nil {
			die("client: %v", err)
		}
		defer c.Close()
		for got := 0; got < n; {
			fs := c.PollRecords(ctx, n-got)
			if err := ctx.Err(); err != nil {
				die("consume: %v after %d", err, got)
			}
			fs.EachRecord(func(r *kgo.Record) {
				if got < n {
					fmt.Println(string(r.Value))
					got++
				}
			})
		}
		if err := c.CommitUncommittedOffsets(ctx); err != nil {
			die("commit: %v", err)
		}
	default:
		die("unknown command %s", os.Args[1])
	}
}
