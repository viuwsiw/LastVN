# DE shop cutover

One-time deployment for the embedded LastVN portal after a successful unified stage.
Keep the full checkout layout. Run as root with the same /usr/bin/python3 as the portal.

    /usr/bin/python3 -IB database/shop/cutover.py apply

The installer expects the unmodified c98414b store modules, an empty notification queue,
rootful Docker and the staged lastvn-unified17 volume. It recreates that container with
a private socket and initializes lastvn_shop. The stage copy stays frozen.
Do not run the old unified stop command or use the staging Compose file on this project
once the database serves the shop. The live Compose file is /opt/lastvn-shop-pg/compose.yaml
with SHOP_SOCKET=/var/lib/lastvn-shop-socket. Include lastvn_shop in regular pg_dump backups.
Protect /root/lastvn-pg-shop-restore, which holds the credential and original data.

Only the portal and embedded bot pause for the final copy. SHOP_PG_ACTIVE means the five
tables matched at transfer and the restarted portal answered the auth status request
and read the queue through PostgreSQL. VPN and account storage remain unchanged.
If installation stops before this marker, inspect the error and service state.
The installer refuses to overwrite an existing deployment. Keep partial files for recovery.

    /usr/bin/python3 -IB /opt/lastvn-shop-pg/cutover.py rollback

Rollback requires a working PostgreSQL database and unchanged SQLite shop tables.
It stops the portal, saves a private dump, copies current orders, consent receipts,
chat, prompts and pending jobs back, verifies them and restores the original modules.
Never restore the entire old accounts.db over newer account data.
