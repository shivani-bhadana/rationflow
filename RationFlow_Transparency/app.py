from flask import Flask, render_template, request, redirect, url_for, session, flash, Response, abort
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from pathlib import Path
from datetime import datetime, date
import sqlite3, os, secrets, hashlib, json, csv, io

BASE=Path(__file__).resolve().parent; DB_PATH=BASE/'instance'/'rationflow.db'
app=Flask(__name__); app.secret_key=os.environ.get('RATIONFLOW_SECRET','replace-this-secret-before-deployment')
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax')
def now(): return datetime.now().isoformat(timespec='seconds')
def db():
 c=sqlite3.connect(DB_PATH,timeout=15); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
def audit(c,actor,action,entity,eid,details):
 r=c.execute('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1').fetchone(); prev=r['event_hash'] if r else 'GENESIS'
 p={'timestamp':now(),'actor':actor or 'SYSTEM','action':action,'entity':entity,'entity_id':str(eid),'details':details,'previous_hash':prev}
 h=hashlib.sha256(json.dumps(p,sort_keys=True,separators=(',',':')).encode()).hexdigest()
 c.execute('INSERT INTO audit_events(created_at,actor,action,entity,entity_id,details,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?)',(p['timestamp'],p['actor'],action,entity,str(eid),json.dumps(details,sort_keys=True),prev,h))
def init_db():
 DB_PATH.parent.mkdir(exist_ok=True)
 with db() as c:
  c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,password_hash TEXT,role TEXT,created_at TEXT);
  CREATE TABLE IF NOT EXISTS beneficiaries(id INTEGER PRIMARY KEY,card_no TEXT UNIQUE COLLATE NOCASE,full_name TEXT,household_size INTEGER,village TEXT,category TEXT,monthly_quota REAL,active INTEGER DEFAULT 1,created_at TEXT);
  CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY,commodity TEXT UNIQUE COLLATE NOCASE,quantity REAL CHECK(quantity>=0),unit TEXT,low_threshold REAL,updated_at TEXT);
  CREATE TABLE IF NOT EXISTS distributions(id INTEGER PRIMARY KEY,transaction_code TEXT UNIQUE,beneficiary_id INTEGER REFERENCES beneficiaries(id),commodity_id INTEGER REFERENCES stock(id),quantity REAL CHECK(quantity>0),distribution_month TEXT,operator TEXT,created_at TEXT,record_hash TEXT,UNIQUE(beneficiary_id,commodity_id,distribution_month));
  CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY,created_at TEXT,actor TEXT,action TEXT,entity TEXT,entity_id TEXT,details TEXT,previous_hash TEXT,event_hash TEXT UNIQUE);
  CREATE TRIGGER IF NOT EXISTS no_dist_update BEFORE UPDATE ON distributions BEGIN SELECT RAISE(ABORT,'Confirmed distribution is immutable'); END;
  CREATE TRIGGER IF NOT EXISTS no_dist_delete BEFORE DELETE ON distributions BEGIN SELECT RAISE(ABORT,'Confirmed distribution cannot be deleted'); END;
  CREATE TRIGGER IF NOT EXISTS no_audit_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'Audit log is append-only'); END;
  CREATE TRIGGER IF NOT EXISTS no_audit_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'Audit log cannot be deleted'); END;''')
  if not c.execute('SELECT 1 FROM users LIMIT 1').fetchone():
   for u,p,r in [('admin','Admin@12345','admin'),('operator','Operator@12345','operator'),('auditor','Auditor@12345','auditor')]: c.execute('INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)',(u,generate_password_hash(p),r,now()))
  if not c.execute('SELECT 1 FROM stock LIMIT 1').fetchone():
   for x,q,t in [('Wheat',1200,150),('Rice',900,150),('Sugar',250,40),('Kerosene',180,30)]: c.execute('INSERT INTO stock(commodity,quantity,unit,low_threshold,updated_at) VALUES(?,?,\'kg\',?,?)',(x,q,t,now()))
  if not c.execute('SELECT 1 FROM beneficiaries LIMIT 1').fetchone():
   for row in [('RF-10001','Aarav Sharma',4,'Shiv Vihar','Priority Household',20),('RF-10002','Meera Devi',5,'Nehru Nagar','Antyodaya',25),('RF-10003','Kabir Singh',3,'Model Town','Priority Household',15)]: c.execute('INSERT INTO beneficiaries(card_no,full_name,household_size,village,category,monthly_quota,created_at) VALUES(?,?,?,?,?,?,?)',(*row,now()))
  if not c.execute('SELECT 1 FROM audit_events LIMIT 1').fetchone(): audit(c,'SYSTEM','INITIALISE','database','1',{'message':'Demo data created'})
def login_required(f):
 @wraps(f)
 def w(*a,**k):
  if not session.get('uid'): return redirect(url_for('login'))
  return f(*a,**k)
 return w
def roles(*rs):
 def d(f):
  @wraps(f)
  @login_required
  def w(*a,**k):
   if session.get('role') not in rs: abort(403)
   return f(*a,**k)
  return w
 return d
@app.before_request
def csrf():
 if request.method=='POST' and request.endpoint!='login' and (not request.form.get('_csrf') or not secrets.compare_digest(request.form['_csrf'],session.get('csrf',''))): abort(400,'Form security token expired. Refresh and try again.')
@app.context_processor
def ctx(): return {'csrf':session.get('csrf',''),'username':session.get('username'),'role':session.get('role')}
@app.route('/')
def home(): return redirect(url_for('dashboard') if session.get('uid') else url_for('login'))
@app.route('/login',methods=['GET','POST'])
def login():
 if request.method=='POST':
  with db() as c: u=c.execute('SELECT * FROM users WHERE username=?',(request.form.get('username','').strip(),)).fetchone()
  if u and check_password_hash(u['password_hash'],request.form.get('password','')):
   session.clear(); session.update(uid=u['id'],username=u['username'],role=u['role'],csrf=secrets.token_urlsafe(32))
   with db() as c: audit(c,u['username'],'LOGIN','user',u['id'],{'role':u['role']})
   return redirect(url_for('dashboard'))
  flash('Incorrect username or password.','error')
 return render_template('login.html')
@app.post('/logout')
@login_required
def logout(): session.clear(); return redirect(url_for('login'))
@app.route('/dashboard')
@login_required
def dashboard():
 with db() as c:
  stats=[c.execute('SELECT COUNT(*) FROM beneficiaries WHERE active=1').fetchone()[0],c.execute('SELECT COUNT(*) FROM distributions').fetchone()[0],c.execute('SELECT COUNT(*) FROM stock').fetchone()[0],c.execute('SELECT COUNT(*) FROM stock WHERE quantity<=low_threshold').fetchone()[0]]
  recent=c.execute('SELECT d.*,b.full_name,b.card_no,s.commodity,s.unit FROM distributions d JOIN beneficiaries b ON b.id=d.beneficiary_id JOIN stock s ON s.id=d.commodity_id ORDER BY d.id DESC LIMIT 8').fetchall(); stocks=c.execute('SELECT * FROM stock ORDER BY commodity').fetchall()
 return render_template('dashboard.html',stats=stats,recent=recent,stocks=stocks)
@app.route('/beneficiaries')
@login_required
def beneficiaries():
 q=request.args.get('q','')
 with db() as c: rows=c.execute('SELECT * FROM beneficiaries WHERE active=1 AND (card_no LIKE ? OR full_name LIKE ? OR village LIKE ?) ORDER BY id DESC',(f'%{q}%',)*3).fetchall()
 return render_template('beneficiaries.html',rows=rows,q=q)
@app.route('/beneficiaries/add',methods=['GET','POST'])
@roles('admin','operator')
def beneficiary_add():
 if request.method=='POST':
  try:
   data=(request.form['card_no'].strip().upper(),request.form['full_name'].strip(),int(request.form['household_size']),request.form['village'].strip(),request.form['category'],float(request.form['monthly_quota']))
   if not all(data[:4]) or not 1<=data[2]<=20 or data[5]<0: raise ValueError()
   with db() as c:
    cur=c.execute('INSERT INTO beneficiaries(card_no,full_name,household_size,village,category,monthly_quota,created_at) VALUES(?,?,?,?,?,?,?)',(*data,now())); audit(c,session['username'],'CREATE','beneficiary',cur.lastrowid,{'card':data[0]})
   flash('Beneficiary registered.','success'); return redirect(url_for('beneficiaries'))
  except sqlite3.IntegrityError: flash('Duplicate ration-card number blocked.','error')
  except (ValueError,KeyError): flash('Please enter valid details.','error')
 return render_template('beneficiary_form.html')
@app.post('/beneficiaries/deactivate/<int:i>')
@roles('admin')
def deactivate(i):
 with db() as c:
  b=c.execute('SELECT * FROM beneficiaries WHERE id=? AND active=1',(i,)).fetchone()
  if not b: abort(404)
  c.execute('UPDATE beneficiaries SET active=0 WHERE id=?',(i,)); audit(c,session['username'],'DEACTIVATE','beneficiary',i,{'card':b['card_no']})
 flash('Beneficiary deactivated; past transactions remain.','success'); return redirect(url_for('beneficiaries'))
@app.route('/stock')
@login_required
def stock_page():
 with db() as c: rows=c.execute('SELECT * FROM stock ORDER BY commodity').fetchall()
 return render_template('stock.html',rows=rows)
@app.post('/stock/receive')
@roles('admin','operator')
def stock_receive():
 try:
  name=request.form['commodity'].strip(); qty=float(request.form['quantity']); threshold=float(request.form['threshold']); unit=request.form['unit']
  if not name or qty<=0 or threshold<0: raise ValueError()
  with db() as c:
   s=c.execute('SELECT * FROM stock WHERE commodity=? COLLATE NOCASE',(name,)).fetchone()
   if s: c.execute('UPDATE stock SET quantity=quantity+?,low_threshold=?,updated_at=? WHERE id=?',(qty,threshold,now(),s['id'])); sid=s['id']
   else: sid=c.execute('INSERT INTO stock(commodity,quantity,unit,low_threshold,updated_at) VALUES(?,?,?,?,?)',(name,qty,unit,threshold,now())).lastrowid
   audit(c,session['username'],'STOCK_RECEIVED','stock',sid,{'commodity':name,'quantity':qty,'unit':unit})
  flash('Stock receipt recorded.','success')
 except (ValueError,KeyError): flash('Enter valid stock details.','error')
 return redirect(url_for('stock_page'))
@app.route('/distribution',methods=['GET','POST'])
@roles('admin','operator')
def distribution():
 with db() as c: people=c.execute('SELECT * FROM beneficiaries WHERE active=1 ORDER BY full_name').fetchall(); goods=c.execute('SELECT * FROM stock ORDER BY commodity').fetchall()
 if request.method=='POST':
  try:
   bid=int(request.form['beneficiary_id']); sid=int(request.form['commodity_id']); qty=round(float(request.form['quantity']),3); month=request.form['month']
   if qty<=0 or len(month)!=7: raise ValueError('Enter a valid quantity and month.')
   code='RF-'+secrets.token_hex(6).upper(); stamp=now()
   with db() as c:
    c.execute('BEGIN IMMEDIATE'); b=c.execute('SELECT * FROM beneficiaries WHERE id=? AND active=1',(bid,)).fetchone(); s=c.execute('SELECT * FROM stock WHERE id=?',(sid,)).fetchone()
    if not b or not s: raise ValueError('Choose a valid beneficiary and commodity.')
    if s['quantity']<qty: raise ValueError('Insufficient stock available.')
    payload=f'{code}|{bid}|{sid}|{qty:.3f}|{month}|{session["username"]}|{stamp}'; rh=hashlib.sha256(payload.encode()).hexdigest()
    c.execute('UPDATE stock SET quantity=quantity-?,updated_at=? WHERE id=?',(qty,stamp,sid))
    did=c.execute('INSERT INTO distributions(transaction_code,beneficiary_id,commodity_id,quantity,distribution_month,operator,created_at,record_hash) VALUES(?,?,?,?,?,?,?,?)',(code,bid,sid,qty,month,session['username'],stamp,rh)).lastrowid
    audit(c,session['username'],'DISTRIBUTION_CONFIRMED','distribution',did,{'transaction':code,'card':b['card_no'],'commodity':s['commodity'],'quantity':qty,'month':month,'record_hash':rh})
   flash('Confirmed immutable transaction: '+code,'success'); return redirect(url_for('records'))
  except sqlite3.IntegrityError: flash('Duplicate blocked: this beneficiary already received this commodity for that month.','error')
  except (ValueError,KeyError) as e: flash(str(e),'error')
 return render_template('distribution.html',people=people,goods=goods,month=date.today().strftime('%Y-%m'))
@app.route('/records')
@login_required
def records():
 q=request.args.get('q','')
 with db() as c: rows=c.execute('SELECT d.*,b.full_name,b.card_no,s.commodity,s.unit FROM distributions d JOIN beneficiaries b ON b.id=d.beneficiary_id JOIN stock s ON s.id=d.commodity_id WHERE d.transaction_code LIKE ? OR b.card_no LIKE ? OR b.full_name LIKE ? ORDER BY d.id DESC LIMIT 500',(f'%{q}%',)*3).fetchall()
 return render_template('records.html',rows=rows,q=q)
def verify():
 with db() as c: rows=c.execute('SELECT * FROM audit_events ORDER BY id').fetchall()
 prev='GENESIS'
 for e in rows:
  p={'timestamp':e['created_at'],'actor':e['actor'],'action':e['action'],'entity':e['entity'],'entity_id':e['entity_id'],'details':json.loads(e['details']),'previous_hash':prev}
  h=hashlib.sha256(json.dumps(p,sort_keys=True,separators=(',',':')).encode()).hexdigest()
  if e['previous_hash']!=prev or e['event_hash']!=h: return False,f'Integrity mismatch at event {e["id"]}'
  prev=e['event_hash']
 return True,f'All {len(rows)} audit events passed verification.'
@app.route('/audit')
@roles('admin','auditor')
def audit_page():
 with db() as c: rows=c.execute('SELECT * FROM audit_events ORDER BY id DESC LIMIT 300').fetchall()
 valid,msg=verify(); return render_template('audit.html',rows=rows,valid=valid,message=msg)
@app.route('/reports')
@login_required
def reports():
 with db() as c: rows=c.execute('SELECT s.commodity,s.unit,COUNT(d.id) transactions,COALESCE(SUM(d.quantity),0) total FROM stock s LEFT JOIN distributions d ON d.commodity_id=s.id GROUP BY s.id').fetchall()
 return render_template('reports.html',rows=rows)
@app.route('/export.csv')
@login_required
def export_csv():
 with db() as c: rows=c.execute('SELECT d.transaction_code,b.card_no,b.full_name,s.commodity,d.quantity,s.unit,d.distribution_month,d.operator,d.created_at,d.record_hash FROM distributions d JOIN beneficiaries b ON b.id=d.beneficiary_id JOIN stock s ON s.id=d.commodity_id ORDER BY d.id DESC').fetchall()
 out=io.StringIO(); w=csv.writer(out); w.writerow(['Transaction ID','Ration Card','Beneficiary','Commodity','Quantity','Unit','Month','Operator','Timestamp','SHA-256']); w.writerows([tuple(x) for x in rows])
 return Response(out.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=rationflow_records.csv'})
@app.errorhandler(403)
def forbidden(e): return render_template('error.html',code=403,message='You do not have permission.'),403
@app.errorhandler(404)
def missing(e): return render_template('error.html',code=404,message='Page not found.'),404
@app.errorhandler(400)
def bad(e): return render_template('error.html',code=400,message=getattr(e,'description','Bad request.')),400
init_db()
if __name__=='__main__': app.run(host='127.0.0.1',port=5000,debug=False)
