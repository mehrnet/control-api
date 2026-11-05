import socket,threading,uuid,tempfile,json,subprocess,os,time,sys
binary=sys.argv[1]
echo=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);echo.bind(('127.0.0.1',0));observed=[]
def serve():
 for _ in range(2):
  body,address=echo.recvfrom(4096);observed.append(address);echo.sendto(body,address)
threading.Thread(target=serve,daemon=True).start()
listener=socket.socket();listener.bind(('127.0.0.1',0));port=listener.getsockname()[1];listener.close();uid=uuid.uuid4()
config={'log':{'loglevel':'warning'},'inbounds':[{'tag':'udp-audit','listen':'127.0.0.1','port':port,'protocol':'vless','settings':{'clients':[{'id':str(uid),'email':'udp-canary@example.invalid'}],'decryption':'none'}}],'outbounds':[{'protocol':'freedom','tag':'direct','settings':{'finalRules':[{'action':'allow','ip':['127.0.0.1/32']}]}}]}
with tempfile.TemporaryDirectory() as root:
 path=root+'/config.json';open(path,'w').write(json.dumps(config));out=open(root+'/out','w+')
 process=subprocess.Popen([binary,'run','-c',path],stderr=out,stdout=out,env={**os.environ,'XRAY_O3_SOCKET_AUDIT':'1'})
 try:
  for _ in range(50):
   try:conn=socket.create_connection(('127.0.0.1',port),timeout=3);break
   except OSError:time.sleep(.1)
  conn.sendall(bytes([0])+uid.bytes+bytes([0,2])+echo.getsockname()[1].to_bytes(2,'big')+bytes([1])+socket.inet_aton('127.0.0.1'))
  def read(n):
   data=b''
   while len(data)<n:data+=conn.recv(n-len(data))
   return data
  for index,payload in enumerate([b'first-canary',b'second-canary']):
   conn.sendall(len(payload).to_bytes(2,'big')+payload)
   if index==0:assert read(2)==b'\x00\x00'
   size=int.from_bytes(read(2),'big');assert read(size)==payload
  time.sleep(.1);out.flush();out.seek(0);lines=out.read().splitlines()
  rows=[json.loads(l.split('O3_SOCKET ',1)[1]) for l in lines if 'O3_SOCKET ' in l]
  assert len(rows)==1,rows
  row=rows[0];assert row['network']=='udp' and row['user_key']=='udp-canary@example.invalid'
  assert row['local_port']==observed[0][1] and row['destination_port']==echo.getsockname()[1]
  print(json.dumps({'udp_user_correct':True,'socket_matches_receiver':True,'two_datagrams_transferred':True,'deduplicated_metadata':True,'local_ip':row['local_ip'],'local_addresses':row['local_addresses']}))
 except Exception:
  out.flush();out.seek(0);print(out.read()[-2500:]);raise
 finally:process.terminate();process.wait(timeout=10);echo.close()
