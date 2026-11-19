-- A server's script that keeps every message its clients send as a record of the stream "events", keyed by the
-- client, so a service that starts later reads the whole conversation back.
--
--   socketley create stream events --anonymous -s
--   socketley events topic create chat --partitions 3
--   socketley create server chat -p 9000 --lua produce.lua -s

function on_client_message(client, msg)
    local r, why = socketley.stream.produce("events", "chat", msg, { key = tostring(client) })
    if not r then
        self.send(client, "not kept: " .. why)
        return
    end
    self.send(client, "kept at " .. r.partition .. "/" .. r.offset)
end
