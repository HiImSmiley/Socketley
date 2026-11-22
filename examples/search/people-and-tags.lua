-- "@" finds people, "#" finds posts by tag: a server runtime's script that answers a client's typing.
--
--   socketley create idp auth -p 9000 --clients /etc/socketley/clients -s
--   socketley create search find --keys /etc/socketley/search.keys -s
--   socketley create server app -p 8000 --lua people-and-tags.lua -s
--
-- The posts index holds {id, text, tags = {...}, author}; its settings make `tags` a facet to filter on:
--   socketley.search.settings("find", "posts", { filterableAttributes = { "tags" } }, { wait = true })
-- A client sends one line as it types: "@an" or "#rust" or plain words, and gets back JSON.

function on_message(id, line)
  if line:sub(1, 1) == "@" then
    -- People: the idp's accounts as its people search finds them, a few as the person types.
    socketley.idp.find_users("auth", line:sub(2), { limit = 5 }, function(users, err)
      local out = {}
      for _, u in ipairs(users or {}) do
        if not u.hidden and not u.disabled then out[#out + 1] = { sub = u.sub, username = u.username, name = u.name } end
      end
      socketley.send(id, socketley.json.encode({ people = out, error = err }))
    end)
  elseif line:sub(1, 1) == "#" then
    -- Tags: the posts carrying the tag, newest first, and the tags beside it with their counts.
    local tag = line:sub(2):gsub('"', "")
    socketley.search.search("find", "posts", { filter = 'tags = "' .. tag .. '"', facets = { "tags" }, limit = 10 },
      function(r, code, why)
        socketley.send(id, socketley.json.encode(r and { posts = r.hits, tags = r.facetDistribution } or { error = why }))
      end)
  else
    socketley.search.search("find", "posts", { q = line, limit = 10 }, function(r, code, why)
      socketley.send(id, socketley.json.encode(r and { posts = r.hits } or { error = why }))
    end)
  end
end
