GRANT CONNECT ON DATABASE lastvn_accounts TO vpn_control,vpn_meter,vpn_reader;
GRANT USAGE ON SCHEMA lastvn TO vpn_control,vpn_meter,vpn_reader;
GRANT SELECT ON lastvn.limits,lastvn.subscriptions,lastvn.traffic TO vpn_reader;
GRANT SELECT,INSERT,DELETE ON lastvn.limits,lastvn.subscriptions TO vpn_control;
GRANT INSERT,SELECT ON lastvn.identities TO vpn_control,vpn_meter;
GRANT SELECT ON lastvn.limits TO vpn_meter;
GRANT SELECT,INSERT,UPDATE ON lastvn.traffic TO vpn_meter;
