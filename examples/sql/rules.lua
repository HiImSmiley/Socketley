-- The sql runtime's own script (--lua): it sees each statement before the engine does.
--
--   socketley create sql app -p 5432 --users /etc/socketley/app.users --dir /var/lib/socketley/app --lua rules.lua -s

-- q.kind is select, insert, update, delete, ddl, ...; q.tables the tables it names; q.app the client's
-- application_name.  The answer is cached per statement shape, user, database and application.
function on_query(q)
    if (q.kind == "update" or q.kind == "delete") and q.tables and q.tables[1] == "ledger" then
        return { refuse = "ledger is append-only" }
    end
    if q.app == "reports" and q.kind == "select" then
        return { timeout_ms = 30000 }
    end
    return nil
end

-- Before a byte is answered: false closes the connection.
function on_connect(c)
    if c.address:find("10.66.", 1, true) == 1 then return false end
    return true
end

-- After the password was checked: false refuses even a right one.
function on_auth(user, method, c)
    return user ~= "intern" or c.address:find("127.0.0.1", 1, true) ~= nil
end
