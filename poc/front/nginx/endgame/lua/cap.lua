local aes = require "resty.aes"
local hmac = require "resty.hmac"
local cook = require "resty.cookie"
local random = require "resty.random"
local sha256 = require "resty.sha256"
local caphtml = require "caphtml"

-- Per-boot secrets loaded once in init_by_lua_block from /run/onion/endgame/secrets.conf (tmpfs).
local salt = ENDGAME_SALT
local session_timeout = ENDGAME_SESSION_TIMEOUT
local master_key = ENDGAME_MASTER_KEY

local function hmac_digest(key, data)
    local hmac_sha256_lib = hmac:new(key, hmac.ALGOS.SHA256)
    hmac_sha256_lib:update(data)
    return hmac_sha256_lib:final()
end

local function sha256_digest(data)
    local sha256_lib = sha256:new()
    sha256_lib:update(data)
    return sha256_lib:final()
end

-- Strict canonical base64 decode for a single dcap cookie value (N1).
local function decode_canonical_dcap_value(val)
    if type(val) ~= "string" then
        return nil
    end
    local len = #val
    if len < 64 or len > 700 or (len % 4) ~= 0 then
        return nil
    end
    if not string.match(val, "^[A-Za-z0-9+/]+=?=?$") then
        return nil
    end
    local decoded = ngx.decode_base64(val)
    if not decoded or #decoded <= 48 then
        return nil
    end
    if ngx.encode_base64(decoded) ~= val then
        return nil
    end
    return decoded
end

-- Encrypts cookie as canonical base64(cookie_token[32] || ciphertext || tag[16]).
local function encrypt(cookie_plaintext)
    local raw_rnd = random.bytes(32)
    if not raw_rnd or #raw_rnd ~= 32 then
        ngx.log(ngx.ERR, "CSPRNG failed in encrypt")
        ngx.exit(500)
    end
    local cookie_token = sha256_digest(raw_rnd)
    local derived_key = hmac_digest(master_key, cookie_token)
    local aes_ctx = aes:new(derived_key, salt, aes.cipher(256, "gcm"), aes.hash.sha256, 1, 12)
    local encrypted = aes_ctx:encrypt(cookie_plaintext)
    return ngx.encode_base64(cookie_token .. encrypted[1] .. encrypted[2])
end

-- Decrypts strictly canonical cookie; returns nil on failure.
local function decrypt(cookie_ciphertext)
    local decoded_cookie = decode_canonical_dcap_value(cookie_ciphertext)
    if not decoded_cookie then
        return nil, "Malformed or non-canonical cookie"
    end
    local cookie_token = string.sub(decoded_cookie, 1, 32)
    local ciphertext = string.sub(decoded_cookie, 33, (#decoded_cookie - 16))
    local cookie_tag = string.sub(decoded_cookie, (#decoded_cookie - 15), #decoded_cookie)
    local derived_key = hmac_digest(master_key, cookie_token)
    local aes_ctx = aes:new(derived_key, salt, aes.cipher(256, "gcm"), aes.hash.sha256, 1, 12)
    return aes_ctx:decrypt(ciphertext, cookie_tag)
end

local function killconnection(pa)
    if pa and pa ~= "no_proxy" then
        local ok, err = ngx.timer.at(0, kill_circuit, ngx.var.remote_addr, pa)
        if not ok then
            ngx.log(ngx.ERR, "failed to create timer: ", tostring(err))
            return
        end
    end
end

-- Key blocked_cookies strictly on SHA-256(decoded 32-byte cookie_token) ONLY for
-- AES-GCM authenticated cookies, using remaining validity TTL (N1/N6/M-1).
local function blockcookies(field, max_ttl)
    local decoded = decode_canonical_dcap_value(field)
    if not decoded then
        return false, "malformed"
    end
    return endgame_ban_authenticated_dcap(decoded, max_ttl)
end

local function generalerror()
    ngx.status = 403
    ngx.header.content_type = "text/plain"
    ngx.say("403 DDOS filter killed your path. Grab a new identity and try again.")
    ngx.flush()
    ngx.exit(403)
end

local function sessionexpired()
    ngx.status = 401
    ngx.header.content_type = "text/html"
    ngx.say('<h1>Session has expired</h1><p>Please reload and complete verification again.</p>')
    ngx.flush()
    ngx.exit(401)
end

local function killblockdrop(pa, field)
    if pa ~= nil then
        killconnection(pa)
    end
    if field ~= nil then
        blockcookies(field, 3600)
    end
    ngx.exit(444)
end

local crypto = {
    encrypt = encrypt,
    decrypt = decrypt,
    blockcookies = blockcookies,
    cook = cook,
    random = random,
}

local cookie, err = cook:new()
if not cookie then
    ngx.log(ngx.ERR, tostring(err))
    ngx.exit(500)
end

local pa = "no_proxy"
if ngx.var.proxy_protocol_addr ~= nil then
    pa = ngx.var.proxy_protocol_addr
end

-- Reject missing or unauthorized Host header (with nil guard).
if not is_allowed_host(ngx.var.http_host) then
    ngx.log(ngx.INFO, "Wrong host (" .. tostring(ngx.var.http_host) .. ") " .. tostring(ngx.var.remote_addr) .. "|" .. pa)
    killblockdrop(pa, nil)
end

-- Only GET and POST are permitted.
if ngx.var.request_method ~= "POST" and ngx.var.request_method ~= "GET" then
    ngx.log(ngx.INFO, "Wrong request (" .. tostring(ngx.var.request_method) .. ") " .. tostring(ngx.var.remote_addr) .. "|" .. pa)
    killblockdrop(pa, nil)
end

-- Require User-Agent header.
if ngx.var.http_user_agent == nil or ngx.var.http_user_agent == "" then
    ngx.log(ngx.INFO, "Missing user agent " .. tostring(ngx.var.remote_addr) .. "|" .. pa)
    killblockdrop(pa, nil)
end

-- Require Referer on POST.
if ngx.var.request_method == "POST" and ngx.var.http_referer == nil then
    ngx.log(ngx.INFO, "Post without referer " .. tostring(ngx.var.remote_addr) .. "|" .. pa)
    killblockdrop(pa, nil)
end

local field, decoded_field, _, derr = parse_canonical_dcap()
if derr ~= nil then
    ngx.log(ngx.INFO, "Rejected dcap cookie (" .. tostring(derr) .. ") " .. tostring(ngx.var.remote_addr) .. "|" .. pa)
    killblockdrop(pa, nil)
end

if decoded_field ~= nil then
    local key_hash = tohex(sha256_digest(string.sub(decoded_field, 1, 32)))
    if endgame_is_token_blocked(key_hash) then
        generalerror()
    end
end

local function issue_queue(pa_id)
    local ni = random.number(5, 20)
    local tstamp = ngx.now() + ni
    local plaintext = random.token(random.number(5, 20)) .. "|queue|" .. tstamp .. "|" .. pa_id .. "|"
    local ciphertext = encrypt(plaintext)
    local ok, serr = cookie:set({
        key = "dcap",
        value = ciphertext,
        path = "/",
        domain = ngx.var.host,
        httponly = true,
        max_age = 30,
        samesite = "Lax",
    })
    if not ok then
        ngx.log(ngx.ERR, tostring(serr))
        ngx.exit(500)
    end
    ngx.header["Refresh"] = ni
    ngx.header.content_type = "text/html"
    ngx.say(ENDGAME_QUEUE_HTML)
    ngx.flush()
    ngx.exit(200)
end

if ngx.var.request_method == "GET" then
    if field == nil then
        if ngx.var.http_sec_fetch_site == "cross-site" then
            ngx.header.content_type = "text/html"
            ngx.say('<head><link rel="icon" href="data:;base64,iVBORw0KGgo="></head><p><a href="/"><span class="btn">Click here to enter...</span></a></p>')
            ngx.flush()
            ngx.exit(200)
        end
        issue_queue(pa)
    else
        local plaintext = decrypt(field)
        if not plaintext then
            -- Strictly canonical base64 cookie (>48 decoded bytes) that failed AES-GCM on this front
            -- (e.g. issued by another Onionbalance front with a different per-boot MASTER_KEY).
            -- Re-queue cleanly instead of silent 444 lockout (malformed cookies were already killed above).
            issue_queue(pa)
        end
        local cookdata = split(plaintext, "|")
        if cookdata[2] == "queue" then
            local ts = tonumber(cookdata[3])
            if not ts or ts > ngx.now() then
                killblockdrop(pa, field)
            end
            if ngx.now() > ts + 60 then
                issue_queue(pa)
            end
            if "no_proxy" ~= cookdata[4] then
                if pa ~= cookdata[4] then
                    ngx.log(ngx.INFO, "QUEUE: Circuit changed (" .. tostring(cookdata[4]) .. " -> " .. pa .. "); re-queuing")
                    issue_queue(pa)
                end
            end
            caphtml.displaycapd(pa, nil, crypto)
            ngx.flush()
            ngx.exit(200)
        elseif cookdata[2] == "cap_not_solved" then
            local ts = tonumber(cookdata[3])
            if not ts or (ts + 60) > ngx.now() then
                ngx.header.content_type = "text/html"
                ngx.say("<h1>Please wait before refreshing</h1>")
                ngx.say("<p>Do not refresh immediately for a new captcha. Wait one minute before retrying.</p>")
                ngx.flush()
                ngx.exit(200)
            end
            caphtml.displaycapd(pa, nil, crypto)
            ngx.flush()
            ngx.exit(200)
        elseif cookdata[2] == "captcha_solved" then
            local ts = tonumber(cookdata[3])
            if not ts or (ts + session_timeout) < ngx.now() then
                caphtml.displaycapd(pa, "Session expired", crypto)
                ngx.flush()
                ngx.exit(200)
            end
        else
            ngx.log(ngx.INFO, "No matching cookie state; circuit: " .. pa)
            issue_queue(pa)
        end
    end
end

if ngx.var.request_method == "POST" then
    if field == nil then
        sessionexpired()
    end

    if field ~= nil then
        local plaintext = decrypt(field)
        if not plaintext then
            -- Canonical cookie from another Onionbalance front on POST; re-queue cleanly.
            issue_queue(pa)
        end
        local cookdata = split(plaintext, "|")
        if cookdata[2] == "queue" then
            killblockdrop(pa, field)
        elseif cookdata[2] == "captcha_solved" then
            return
        elseif cookdata[2] == "cap_not_solved" then
            local ts = tonumber(cookdata[3])
            if not ts or (ts + session_timeout) < ngx.now() then
                caphtml.displaycapd(pa, "Session expired", crypto)
                ngx.flush()
                ngx.exit(200)
            end

            if (ts + 60) < ngx.now() then
                caphtml.displaycapd(pa, "Captcha expired", crypto)
                ngx.flush()
                ngx.exit(200)
            end

            -- M-2: check circuit binding and Content-Length BEFORE reading request body.
            if "no_proxy" ~= cookdata[4] then
                if pa ~= cookdata[4] then
                    ngx.log(ngx.INFO, "CAPTCHA SOLVE POST: Circuit changed (" .. tostring(cookdata[4]) .. " -> " .. pa .. "); re-queuing")
                    issue_queue(pa)
                end
            end
            local cl_hdr = tonumber(ngx.var.http_content_length or "0")
            if cl_hdr and cl_hdr > 2048 then
                ngx.log(ngx.INFO, "CAPTCHA SOLVE POST: Content-Length too large (" .. tostring(cl_hdr) .. ") for " .. pa)
                killblockdrop(pa, field)
            end

            ngx.req.read_body()
            local dataraw = ngx.req.get_body_data()
            if dataraw == nil then
                caphtml.displaycapd(pa, "You didn't submit anything. Try again.", crypto)
                ngx.flush()
                ngx.exit(200)
            end

            if string.len(dataraw) > string.len(field) then
                ngx.log(ngx.INFO, "CAPTCHA SOLVE POST: excessively long POST body for " .. pa)
                killblockdrop(pa, field)
            end

            local data = split(dataraw, "&")
            local sentcap = ""
            for index, value in ipairs(data) do
                if index > string.len(cookdata[5] or "") then
                    ngx.log(ngx.INFO, "CAPTCHA SOLVE POST: excessively long answer for " .. pa)
                    killblockdrop(pa, field)
                    break
                end
                local splitvalue = split(value, "=")[2]
                if splitvalue == nil then
                    caphtml.displaycapd(pa, "You Got That Wrong. Try again", crypto)
                    ngx.flush()
                    ngx.exit(200)
                end
                sentcap = sentcap .. splitvalue
            end

            if string.lower(sentcap) == string.lower(cookdata[5] or "") then
                -- M-1 / L-8: atomically consume challenge cookie via safe_add; fail closed on replay or low memory.
                local consumed, cerr = endgame_consume_dcap(decoded_field, 90)
                if not consumed then
                    if cerr == "exists" then
                        killblockdrop(pa, nil)
                    end
                    ngx.log(ngx.ERR, "CAPTCHA SOLVE POST: refusing solve due to consume error: ", tostring(cerr))
                    ngx.exit(503)
                end
                cookdata[1] = random.token(random.number(5, 20))
                cookdata[2] = "captcha_solved"
                cookdata[3] = ngx.now()
                cookdata[6] = "0"
                local ciphertext = encrypt(table.concat(cookdata, "|"))
                local ok = cookie:set({
                    key = "dcap",
                    value = ciphertext,
                    path = "/",
                    domain = ngx.var.host,
                    httponly = true,
                    max_age = session_timeout,
                    samesite = "Lax",
                })
                if not ok then
                    ngx.log(ngx.ERR, "cookie set failed after captcha solve")
                    ngx.exit(500)
                end
                local redirect_to = ngx.var.uri
                if ngx.var.query_string ~= nil then
                    redirect_to = redirect_to .. "?" .. ngx.var.query_string
                end
                return ngx.redirect(redirect_to)
            else
                caphtml.displaycapd(pa, "You Got That Wrong. Try again", crypto)
                ngx.flush()
                ngx.exit(200)
            end
        end
    else
        sessionexpired()
    end
end
