-- Sign-in history keeps only the network (IPv4 /24, IPv6 /48) and the country: shrink what is already stored.
UPDATE login_history
SET ip_address = network(set_masklen(ip_address::inet, CASE WHEN family(ip_address::inet) = 4 THEN 24 ELSE 48 END))::text
WHERE ip_address ~ '^[0-9A-Fa-f:.]+$' AND ip_address !~ '/';

UPDATE login_history
SET location = NULLIF(btrim(regexp_replace(location, '^.*,', '')), '')
WHERE location LIKE '%,%';

DELETE FROM login_history WHERE timestamp::timestamp < now() - INTERVAL '30 days';
