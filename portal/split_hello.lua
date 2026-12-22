-- Read only handshake records. Never change or log bytes sent by the client.
local function name(h)
    local function u16(i) return string.unpack(">I2", h, i) end
    local i = 39
    i = i + 1 + h:byte(i)
    i = i + 2 + u16(i)
    i = i + 1 + h:byte(i)
    if i + 1 + u16(i) ~= #h then return end
    i = i + 2
    local sni
    while i <= #h do
        local kind, n = u16(i), u16(i+2)
        i = i + 4
        if i+n-1 > #h then return end
        if kind == 0 then
            if sni or n < 6 or u16(i) ~= n-2 or h:byte(i+2) ~= 0 or u16(i+3) ~= n-5 then return end
            sni = h:sub(i+5,i+n-1):lower()
        end
        i = i+n
    end
    return sni
end

local function fragmented(txn)
    local offset, h = 0, ""
    for record = 1, 8 do
        local header = txn.req:data(offset,5)
        if not header or #header ~= 5 or header:byte(1) ~= 22 or header:byte(2) ~= 3 then return end
        local n = string.unpack(">I2",header,4)
        if n == 0 or offset+5+n > 14000 then return end
        local part = txn.req:data(offset+5,n)
        if not part or #part ~= n then return end
        h = h .. part
        offset = offset+5+n
        if h:byte(1) ~= 1 then return end
        if #h >= 4 then
            local total = 4 + string.unpack(">I3",h,2)
            if total > 14000 then return end
            if #h >= total then
                if record > 1 then return name(h:sub(1,total)) end
                return
            end
        end
    end
end

core.register_action("lastvn_sni", {"tcp-req"}, function(txn)
    local ok, host = pcall(fragmented, txn)
    if ok and (host == "lastvn.ru" or host == "92-243-74-67.sslip.io") then
        txn:set_var("txn.lastvn_sni", host)
    end
end)
