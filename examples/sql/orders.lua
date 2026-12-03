-- A server's script writing through a sql runtime named `app` (start.sh): socketley.sql waits inside a handler,
-- and answers nil, a SQLSTATE and a sentence where Postgres would answer an error.
--
--   socketley create server orders -p 9000 --lua orders.lua -s
--   echo 'order 1 2' | nc -q1 localhost 9000

local opt = { db = "shop", user = "alice" }

function on_client_message(id, msg)
    local product, qty = msg:match("^order (%d+) (%d+)")
    if not product then
        return self.send(id, "usage: order <product> <quantity>")
    end
    local r, code, why = socketley.sql.query("app", "SELECT name, price FROM product WHERE id = $1", { product }, opt)
    if not r then return self.send(id, "error " .. code .. ": " .. why) end
    if r.count == 0 then return self.send(id, "no such product") end
    -- Both statements or neither: a batch is one transaction.
    local ok, bcode = socketley.sql.batch("app", {
        { "CREATE TABLE IF NOT EXISTS orders (id bigserial PRIMARY KEY, product int, qty int CHECK (qty > 0))" },
        { "INSERT INTO orders (product, qty) VALUES ($1, $2)", { product, qty } },
    }, opt)
    if not ok then return self.send(id, "refused " .. bcode) end
    -- Every session that ran LISTEN orders hears of it.
    socketley.sql.notify("app", "orders", r.rows[1].name .. " x" .. qty, opt)
    self.send(id, "ordered " .. qty .. " x " .. r.rows[1].name .. " at " .. r.rows[1].price)
end
