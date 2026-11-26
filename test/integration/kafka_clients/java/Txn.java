// Txn.java <bootstrap> <prefix>: Apache Kafka's own transactional producer and read_committed consumer against a broker,
// run from source (java -cp "$KAFKA_HOME/libs/*" Txn.java): a commit, an abort, an abort with nothing sent, offsets
// sent with a commit and with an abort, a zombie fenced by a second producer of its id, and what read_committed and
// read_uncommitted then see. The client speaks transaction.version 2 (Produce v12 without AddPartitionsToTxn, EndTxn v5)
// when the broker finalizes it, else version 1: the test runs it under each. Prints "ok <row>" / "bad <row> -- why"
// and "end" last.
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;

public class Txn
{
    static String boot;

    static void check(String name, boolean cond, Object detail)
    {
        String d = String.valueOf(detail);
        System.out.println((cond ? "ok " : "bad ") + name + (cond ? "" : " -- " + d.substring(0, Math.min(d.length(), 400))));
        System.out.flush();
    }

    static KafkaProducer<String, String> producer(String id)
    {
        Properties p = new Properties();
        p.put("bootstrap.servers", boot);
        p.put("transactional.id", id);
        p.put("key.serializer", StringSerializer.class.getName());
        p.put("value.serializer", StringSerializer.class.getName());
        p.put("max.block.ms", "20000");
        p.put("delivery.timeout.ms", "20000");
        p.put("request.timeout.ms", "10000");
        return new KafkaProducer<>(p);
    }

    // A consumer of the group that has not joined it: its metadata is the group's id at no generation, as a
    // consume-transform-produce loop sends before its first rebalance.
    static KafkaConsumer<String, String> groupMember(String group)
    {
        Properties p = new Properties();
        p.put("bootstrap.servers", boot);
        p.put("group.id", group);
        p.put("enable.auto.commit", "false");
        p.put("key.deserializer", StringDeserializer.class.getName());
        p.put("value.deserializer", StringDeserializer.class.getName());
        return new KafkaConsumer<>(p);
    }

    static List<String> read(String topic, String isolation)
    {
        Properties p = new Properties();
        p.put("bootstrap.servers", boot);
        p.put("isolation.level", isolation);
        p.put("enable.auto.commit", "false");
        p.put("key.deserializer", StringDeserializer.class.getName());
        p.put("value.deserializer", StringDeserializer.class.getName());
        List<String> got = new ArrayList<>();
        try (KafkaConsumer<String, String> c = new KafkaConsumer<>(p))
        {
            TopicPartition tp = new TopicPartition(topic, 0);
            c.assign(List.of(tp));
            c.seekToBeginning(List.of(tp));
            // To the end the consumer may read: read_committed's is the last stable offset.
            long end = c.endOffsets(List.of(tp)).get(tp);
            long deadline = System.currentTimeMillis() + 15000;
            while (c.position(tp) < end && System.currentTimeMillis() < deadline)
                for (ConsumerRecord<String, String> r : c.poll(Duration.ofMillis(500)))
                    got.add(r.value());
        }
        return got;
    }

    public static void main(String[] args) throws Exception
    {
        boot = args[0];
        String pre = args[1], topic = pre + "-t", src = pre + "-src", group = pre + "-g";
        TopicPartition srcp = new TopicPartition(src, 0);
        Properties ap = new Properties();
        ap.put("bootstrap.servers", boot);
        try (Admin admin = Admin.create(ap))
        {
            admin.createTopics(List.of(new NewTopic(topic, 1, (short) 1), new NewTopic(src, 1, (short) 1))).all().get(30, TimeUnit.SECONDS);

            try (KafkaProducer<String, String> p = producer(pre + "-tx"); KafkaConsumer<String, String> member = groupMember(group))
            {
                p.initTransactions();
                // Committed: three records.
                p.beginTransaction();
                for (String v : List.of("c1", "c2", "c3"))
                    p.send(new ProducerRecord<>(topic, 0, "k", v)).get(20, TimeUnit.SECONDS);
                p.commitTransaction();
                check("a transaction of three records commits", true, "");
                // Aborted: two.
                p.beginTransaction();
                for (String v : List.of("a1", "a2"))
                    p.send(new ProducerRecord<>(topic, 0, "k", v)).get(20, TimeUnit.SECONDS);
                p.abortTransaction();
                check("a transaction of two records aborts", true, "");
                // Aborted with nothing sent, then a commit after it: the producer goes on.
                p.beginTransaction();
                p.abortTransaction();
                check("an abort with nothing sent is taken", true, "");
                // Offsets sent with a commit are the group's; those sent with an abort are not.
                p.beginTransaction();
                p.send(new ProducerRecord<>(topic, 0, "k", "o1")).get(20, TimeUnit.SECONDS);
                p.sendOffsetsToTransaction(Map.of(srcp, new OffsetAndMetadata(5)), member.groupMetadata());
                p.commitTransaction();
                p.beginTransaction();
                p.send(new ProducerRecord<>(topic, 0, "k", "o2")).get(20, TimeUnit.SECONDS);
                p.sendOffsetsToTransaction(Map.of(srcp, new OffsetAndMetadata(9)), member.groupMetadata());
                p.abortTransaction();
                Map<TopicPartition, OffsetAndMetadata> offs =
                    admin.listConsumerGroupOffsets(group).partitionsToOffsetAndMetadata().get(20, TimeUnit.SECONDS);
                OffsetAndMetadata at = offs.get(srcp);
                check("offsets sent with a commit are the group's, those sent with an abort are not",
                      at != null && at.offset() == 5, offs);
            }
            catch (Exception e)
            {
                check("the transactional producer runs its transactions", false, e);
            }

            // A zombie: a second producer of the same id fences the first, whose open transaction is aborted.
            KafkaProducer<String, String> zombie = producer(pre + "-z");
            zombie.initTransactions();
            zombie.beginTransaction();
            zombie.send(new ProducerRecord<>(topic, 0, "k", "z1")).get(20, TimeUnit.SECONDS);
            try (KafkaProducer<String, String> fresh = producer(pre + "-z"))
            {
                fresh.initTransactions();
                String why = "it committed";
                try
                {
                    zombie.commitTransaction();
                }
                catch (KafkaException e)
                {
                    why = e.getClass().getSimpleName();
                }
                check("a producer fenced by a second of its id cannot commit", !why.equals("it committed"), why);
                fresh.beginTransaction();
                fresh.send(new ProducerRecord<>(topic, 0, "k", "f1")).get(20, TimeUnit.SECONDS);
                fresh.commitTransaction();
                check("and the second commits", true, "");
            }
            finally
            {
                zombie.close(Duration.ofSeconds(1));
            }
        }

        List<String> committed = read(topic, "read_committed");
        check("read_committed sees exactly the committed records", committed.equals(List.of("c1", "c2", "c3", "o1", "f1")), committed);
        List<String> all = read(topic, "read_uncommitted");
        check("read_uncommitted sees every record, none of the markers",
              all.equals(List.of("c1", "c2", "c3", "a1", "a2", "o1", "o2", "z1", "f1")), all);
        System.out.println("end");
    }
}
