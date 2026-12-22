from http.server import BaseHTTPRequestHandler, HTTPServer
import datetime
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200 if self.path.split('?')[0] in ('/', '/health') else 404);self.end_headers();self.wfile.write(b'SOC lab HTTP response\n')
 def log_message(self, fmt, *args):
  with open('/home/lab/soc-lab-web/access.log','a') as f:
   f.write('%s - - [%s] %s\n' % (self.client_address[0],datetime.datetime.now().astimezone().strftime('%d/%b/%Y:%H:%M:%S %z'),fmt % args))
HTTPServer(('192.0.2.20',8081),Handler).serve_forever()
