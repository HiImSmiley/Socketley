// client.js: test_stream_clients.sh's kafkajs client (KafkaJS, the Node.js client), from the kafkajs module of
// KAFKAJS_DIR/node_modules (kafka_clients/kafkajs/install.sh puts it there, the version package-lock.json pins).
//
//   node client.js rw <brokers> <topic>                 produce r1..r20 to partition 0, then read them back, a line each
//   node client.js group <brokers> <topic> <group> <n>  a group member from the earliest offset: the first n values,
//                                                        a line each, then their offsets committed
"use strict";
const path = require("path");
const { Kafka, logLevel } = require(path.join(process.env.KAFKAJS_DIR || __dirname, "node_modules", "kafkajs"));

function die(m) { process.stderr.write(m + "\n"); process.exit(1); }

async function main() {
    const [cmd, brokers, topic, group, nstr] = process.argv.slice(2);
    if (!cmd || !brokers || !topic) die("usage: client.js rw <brokers> <topic> | client.js group <brokers> <topic> <group> <n>");
    const kafka = new Kafka({ clientId: "socketley-test", brokers: brokers.split(","), logLevel: logLevel.NOTHING });
    const timer = setTimeout(() => die("timed out"), 30000);
    if (cmd === "rw") {
        const p = kafka.producer({ idempotent: true, maxInFlightRequests: 1 });
        await p.connect();
        for (let i = 1; i <= 20; i++)
            await p.send({ topic, acks: -1, messages: [{ partition: 0, value: "r" + i }] });
        await p.disconnect();
        // KafkaJS reads through a group; a group of its own, from the start, stands in for an assigned reader.
        const c = kafka.consumer({ groupId: "rw-" + topic + "-" + process.pid });
        await c.connect();
        await c.subscribe({ topic, fromBeginning: true });
        let got = 0;
        await new Promise((resolve) => {
            c.run({ eachMessage: async ({ message }) => { if (got < 20) { console.log(message.value.toString()); if (++got === 20) resolve(); } } });
        });
        await c.disconnect();
    } else if (cmd === "group") {
        const n = parseInt(nstr, 10);
        const c = kafka.consumer({ groupId: group });
        await c.connect();
        await c.subscribe({ topic, fromBeginning: true });
        let got = 0;
        await new Promise((resolve) => {
            c.run({
                autoCommit: false,
                eachMessage: async ({ topic: t, partition, message }) => {
                    if (got >= n) return;
                    console.log(message.value.toString());
                    if (++got === n) {
                        await c.commitOffsets([{ topic: t, partition, offset: (BigInt(message.offset) + 1n).toString() }]);
                        resolve();
                    }
                },
            });
        });
        await c.disconnect();
    } else {
        die("unknown command " + cmd);
    }
    clearTimeout(timer);
}
main().catch((e) => die(String(e && e.stack || e)));
