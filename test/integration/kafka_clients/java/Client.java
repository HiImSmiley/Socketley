// Client: test_stream_clients.sh's Java client, Apache Kafka's own (kafka-clients of the Kafka release the comparison
// tests use, $KAFKA_HOME/libs), run from source with `java -cp "$KAFKA_HOME/libs/*" Client.java`.
//
//	java Client.java rw <brokers> <topic>                 produce r1..r20 to partition 0 (acks=all, idempotent), then
//	                                                      read them back with an assigned consumer, a line each
//	java Client.java group <brokers> <topic> <group> <n>  a group member from the earliest offset: the first n values,
//	                                                      a line each, then their offsets committed (commitSync)
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;

public class Client {
    static void die(String m) {
        System.err.println(m);
        System.exit(1);
    }

    public static void main(String[] a) throws Exception {
        if (a.length < 3)
            die("usage: Client rw <brokers> <topic> | Client group <brokers> <topic> <group> <n>");
        String brokers = a[1], topic = a[2];
        long until = System.currentTimeMillis() + 30_000;
        if (a[0].equals("rw")) {
            Properties p = new Properties();
            p.put("bootstrap.servers", brokers);
            p.put("acks", "all");
            p.put("enable.idempotence", "true");
            try (KafkaProducer<String, String> pr = new KafkaProducer<>(p, new StringSerializer(), new StringSerializer())) {
                for (int i = 1; i <= 20; i++)
                    pr.send(new ProducerRecord<>(topic, 0, null, "r" + i)).get();
            }
            Properties c = new Properties();
            c.put("bootstrap.servers", brokers);
            try (KafkaConsumer<String, String> co = new KafkaConsumer<>(c, new StringDeserializer(), new StringDeserializer())) {
                TopicPartition tp = new TopicPartition(topic, 0);
                co.assign(List.of(tp));
                co.seekToBeginning(List.of(tp));
                int got = 0;
                while (got < 20) {
                    if (System.currentTimeMillis() > until)
                        die("consume: timed out after " + got);
                    for (ConsumerRecord<String, String> r : co.poll(Duration.ofMillis(500))) {
                        System.out.println(r.value());
                        got++;
                    }
                }
            }
        } else if (a[0].equals("group")) {
            if (a.length < 5)
                die("usage: Client group <brokers> <topic> <group> <n>");
            int n = Integer.parseInt(a[4]);
            Properties c = new Properties();
            c.put("bootstrap.servers", brokers);
            c.put("group.id", a[3]);
            c.put("auto.offset.reset", "earliest");
            c.put("enable.auto.commit", "false");
            c.put("max.poll.records", "1");
            try (KafkaConsumer<String, String> co = new KafkaConsumer<>(c, new StringDeserializer(), new StringDeserializer())) {
                co.subscribe(List.of(topic));
                int got = 0;
                ConsumerRecord<String, String> last = null;
                while (got < n) {
                    if (System.currentTimeMillis() > until)
                        die("consume: timed out after " + got);
                    for (ConsumerRecord<String, String> r : co.poll(Duration.ofMillis(500))) {
                        if (got < n) {
                            System.out.println(r.value());
                            got++;
                            last = r;
                        }
                    }
                }
                co.commitSync(Map.of(new TopicPartition(last.topic(), last.partition()), new OffsetAndMetadata(last.offset() + 1)));
            }
        } else {
            die("unknown command " + a[0]);
        }
    }
}
