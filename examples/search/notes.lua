-- The search runtime's callbacks (declared.sh): a document shaped before it is indexed, a search held to a rule,
-- and each task's end written to the log.

-- A note without a title takes its first line; one marked secret is not indexed at all.
function on_index(index, doc)
  if doc.secret then return nil end
  if index == "notes" and (doc.title == nil or doc.title == "") and doc.body then
    doc.title = doc.body:match("^[^\n]*")
  end
  return doc
end

-- Searches of the handbook never see drafts, whatever the page asks.
function on_search(index, query, who)
  if index ~= "handbook" then return nil end
  local draft = "draft != true"
  if query.filter and query.filter ~= "" then
    query.filter = "(" .. query.filter .. ") AND " .. draft
  else
    query.filter = draft
  end
  return query
end

function on_task(task)
  socketley.log("search task " .. task.uid .. " " .. task.type .. " " .. task.status)
end
