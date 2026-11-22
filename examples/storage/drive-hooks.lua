-- =============================================================================
-- drive-hooks.lua - A storage runtime's script deciding who signs in to its network drives and what they open
-- =============================================================================
--
-- USAGE:
--   socketley create storage nas -p 9000 --dir /var/lib/socketley/nas --smb 445 \
--       --shares /etc/socketley/shares --lua drive-hooks.lua -s
--   smbclient //nas/dokumente -U kasse -c 'put rechnung.pdf'      # allowed
--   smbclient //nas/dokumente -U kasse -c 'put setup.exe'         # NT_STATUS_ACCESS_DENIED
--
-- on_session(s) runs once a client has signed in, before it is told so; on_file(f) before a file or folder is
-- opened or made. Return nothing or true to allow, false to refuse; a raise or any other value refuses too.
-- Both run on a coroutine: a hook may ask another runtime (socketley.storage.head, a db query) and the drive
-- waits for its answer while the daemon serves everyone else.

-- Sign-ins: s.user, s.guest, s.client (address:port), s.protocol ("smb"), s.device (an idp drive password's
-- device label), s.principal.
local closed_hours = { [0] = true, [1] = true, [2] = true, [3] = true, [4] = true, [5] = true }

function on_session(s)
    -- The scanner's user only from the scanner.
    if s.user == "scanner" and not s.client:match("^192%.168%.10%.50:") then
        return false
    end
    -- Nobody but the admins in the small hours.
    if closed_hours[tonumber(os.date("!%H"))] and s.user ~= "admin" then
        return false
    end
end

-- Opens: the fields of s and f.share, f.bucket, f.key, f.path (from the share's root), f.write, f.remove,
-- f.create, f.directory.
local blocked = { exe = true, scr = true, bat = true, cmd = true, js = true, vbs = true }

function on_file(f)
    -- No programs written onto the shares; reading what is there stays possible.
    local ext = f.path:match("%.([%w]+)$")
    if (f.write or f.create) and ext and blocked[ext:lower()] then
        return false
    end
    -- The archive is read-only to everyone but the treasurer, whatever the share file says.
    if f.share == "dokumente" and f.path:match("^archiv/") and (f.write or f.remove) and f.user ~= "kasse" then
        return false
    end
end
