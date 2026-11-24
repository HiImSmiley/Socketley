// sarama: test_stream_clients.sh's Sarama client (github.com/IBM/sarama).
//
//	sarama rw <brokers> <topic>                 produce r1..r20 to partition 0, then read them back, a line each
//	sarama group <brokers> <topic> <group> <n>  a group member from the oldest offset: the first n values, a line each
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/IBM/sarama"
)

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }

type member struct {
	n, got int
	done   chan struct{}
}

func (m *member) Setup(sarama.ConsumerGroupSession) error   { return nil }
func (m *member) Cleanup(sarama.ConsumerGroupSession) error { return nil }
func (m *member) ConsumeClaim(s sarama.ConsumerGroupSession, c sarama.ConsumerGroupClaim) error {
	for msg := range c.Messages() {
		if m.got < m.n {
			fmt.Println(string(msg.Value))
			m.got++
			s.MarkMessage(msg, "")
			if m.got == m.n {
				s.Commit()
				close(m.done)
				return nil
			}
		}
	}
	return nil
}

func main() {
	if len(os.Args) < 4 {
		die("usage: sarama rw <brokers> <topic> | sarama group <brokers> <topic> <group> <n>")
	}
	brokers, topic := strings.Split(os.Args[2], ","), os.Args[3]
	cfg := sarama.NewConfig()
	cfg.Version = sarama.V3_6_0_0
	cfg.Producer.Return.Successes = true
	cfg.Producer.RequiredAcks = sarama.WaitForAll
	cfg.Producer.Partitioner = sarama.NewManualPartitioner
	cfg.Consumer.Offsets.Initial = sarama.OffsetOldest
	switch os.Args[1] {
	case "rw":
		p, err := sarama.NewSyncProducer(brokers, cfg)
		if err != nil {
			die("producer: %v", err)
		}
		for i := 1; i <= 20; i++ {
			if _, _, err := p.SendMessage(&sarama.ProducerMessage{Topic: topic, Partition: 0,
				Value: sarama.StringEncoder(fmt.Sprintf("r%d", i))}); err != nil {
				die("produce: %v", err)
			}
		}
		p.Close()
		c, err := sarama.NewConsumer(brokers, cfg)
		if err != nil {
			die("consumer: %v", err)
		}
		defer c.Close()
		pc, err := c.ConsumePartition(topic, 0, sarama.OffsetOldest)
		if err != nil {
			die("partition: %v", err)
		}
		defer pc.Close()
		t := time.After(30 * time.Second)
		for got := 0; got < 20; got++ {
			select {
			case m := <-pc.Messages():
				fmt.Println(string(m.Value))
			case <-t:
				die("consume: timed out after %d", got)
			}
		}
	case "group":
		if len(os.Args) < 6 {
			die("usage: sarama group <brokers> <topic> <group> <n>")
		}
		n, _ := strconv.Atoi(os.Args[5])
		g, err := sarama.NewConsumerGroup(brokers, os.Args[4], cfg)
		if err != nil {
			die("group: %v", err)
		}
		defer g.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		m := &member{n: n, done: make(chan struct{})}
		go func() {
			for ctx.Err() == nil {
				if err := g.Consume(ctx, []string{topic}, m); err != nil {
					return
				}
			}
		}()
		select {
		case <-m.done:
		case <-ctx.Done():
			die("group: timed out after %d", m.got)
		}
	default:
		die("unknown command %s", os.Args[1])
	}
}
