import unittest
from unittest.mock import patch
import pathcheck as pc


class Paths(unittest.TestCase):
    def test_connections(self):
        rows='0 0 [fd42:4c56:72::3]:443 [fd42:4c56:72::1]:12001\n0 0 [::1]:44000 [2a14:a084:20ad::2]:19450'
        with patch.object(pc,'run',return_value=rows):
            self.assertEqual(pc.connections(True),{'viaRU':1,'WSS':1})

    def test_policy(self):
        conf={'outbounds':[{'protocol':'socks','tag':'ru-v4','settings':{'servers':[{'address':pc.RU,'port':11086}]}}],
              'routing':{'rules':[{'ip':['geoip:ru'],'outboundTag':'ru-v4'}]}}
        self.assertEqual(pc.policy(conf),'WG RU-IP=ru-v4')
        conf['outbounds'][0]['settings']['servers'][0]['port']=123
        self.assertEqual(pc.policy(conf),'OTHER_RU_EXIT')

    def test_accounts(self):
        c=dict(inbounds=[dict(port=443,protocol='vless',tag='main',settings=dict(clients=[]))],routing=dict(rules=[]),outbounds=[])
        limits={}
        for i in range(2):
            name=str(i)
            tag='lastos-limit-'+name
            limits[name]=dict(port=16100+i)
            c['inbounds'][0]['settings']['clients'].append(dict(email=name))
            c['routing']['rules'].append(dict(inboundTag=['main'],user=[name],outboundTag=tag))
            c['outbounds'].append(dict(tag=tag,settings=dict(vnext=[dict(address='127.0.0.1',port=16100+i)])))
        self.assertEqual(pc.check_meters(c,limits),(2,0))
        c['routing']['rules'].insert(0,dict(outboundTag='direct'))
        self.assertEqual(pc.check_meters(c,limits),(2,2))


if __name__=='__main__':
    unittest.main()
