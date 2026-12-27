import os
import re
import tempfile
import unittest
from pathlib import Path

TEMP = tempfile.TemporaryDirectory()
os.environ["LEDGER_DB"] = str(Path(TEMP.name) / "test.db")
from app import app, db
from fastapi.testclient import TestClient

MONTH = "2026-12"
DAY = MONTH + "-15"
PW = "A-strong-password!"
PIN = "583279"


def csrf(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def register(client, email, name):
    response = client.get("/register")
    response = client.post("/register",data={"csrf":csrf(response.text),"name":name,"email":email,
        "password":PW,"confirm":PW,"mpin":PIN,"confirm_mpin":PIN})
    assert "Save your recovery details" in response.text, response.text[:1000]
    return (re.search(r'<strong>(\d{8})</strong>',response.text).group(1),
            re.search(r'<code>([^<]+)</code>',response.text).group(1))


def login(client,email,method="password",credential=PW):
    response = client.get("/login")
    return client.post("/login",data={"csrf":csrf(response.text),"email":email,
        "method":method,"credential":credential},follow_redirects=False)


def post(client,path,**fields):
    token = csrf(client.get("/?month="+MONTH).text)
    return client.post(path,data={"csrf":token,**fields},follow_redirects=False)


class IntegrationTests(unittest.TestCase):
    def test_full_workflow(self):
        a,b=TestClient(app),TestClient(app)
        email1,email2="mohit@example.com","second@example.com"
        rid,key=register(a,email1,"Mohit")
        register(b,email2,"Second")
        self.assertEqual(a.get("/",follow_redirects=False).status_code,303)
        self.assertEqual(login(a,email1,credential="wrong").status_code,200)
        result=login(a,email1)
        self.assertEqual(result.status_code,303)
        self.assertIn("HttpOnly",result.headers["set-cookie"])
        self.assertIn("samesite=strict",result.headers["set-cookie"].lower())
        self.assertEqual(login(b,email2,"mpin",PIN).status_code,303)
        self.assertEqual(a.post("/save",data={}).status_code,403)
        self.assertEqual(post(a,"/save",day=DAY,kind="Income",category="Salary",amount="30000",note="Salary").status_code,303)
        self.assertEqual(post(a,"/save",day=DAY,kind="Expense",category="Food",amount="499.25",note="Weekly grocery shop").status_code,303)
        self.assertEqual(post(a,"/save",day=DAY,kind="Expense",category="Travel",amount="150.75",note="=unsafe").status_code,303)
        self.assertEqual(post(a,"/budget",month=MONTH,amount="5000").status_code,303)
        dash=a.get("/?month="+MONTH)
        self.assertEqual(dash.status_code,200)
        self.assertIn("₹29,350.00",dash.text)
        self.assertIn("₹650.00",dash.text)
        self.assertIn("₹4,350.00 remaining",dash.text)
        self.assertNotIn("Weekly grocery shop", b.get("/?month="+MONTH).text)
        self.assertIn("Weekly grocery shop", a.get("/?month="+MONTH+"&q=Weekly").text)
        export=a.get("/export?month="+MONTH)
        self.assertIn("text/csv",export.headers["content-type"])
        self.assertIn("'=unsafe",export.text)
        self.assertNotIn("Weekly grocery shop",b.get("/export?month="+MONTH).text)
        with db() as con: ident=con.execute("SELECT id FROM transactions WHERE note='Weekly grocery shop'").fetchone()[0]
        self.assertEqual(post(b,"/delete/"+str(ident),month=MONTH).status_code,404)
        self.assertEqual(post(b,"/save",id=str(ident),day=DAY,kind="Expense",category="Food",amount="1",note="stolen").status_code,404)
        self.assertEqual(post(a,"/save",id=str(ident),day=DAY,kind="Expense",category="Food",amount="500",note="Updated groceries").status_code,303)
        self.assertIn("Updated groceries",a.get("/?month="+MONTH).text)
        self.assertEqual(post(a,"/delete/"+str(ident),month=MONTH).status_code,303)
        self.assertNotIn("Updated groceries",a.get("/?month="+MONTH).text)
        # A second authenticated session must be revoked when the password is reset.
        other=TestClient(app)
        self.assertEqual(login(other,email1,"mpin",PIN).status_code,303)
        self.assertEqual(post(a,"/logout").status_code,303)
        page=a.get("/recover")
        wrong=a.post("/recover",data={"csrf":csrf(page.text),"email":email1,"recovery_id":rid,"recovery_key":"wrong","target":"password","new_credential":"New-secure-password!","confirm":"New-secure-password!"})
        self.assertIn("Invalid recovery details.",wrong.text)
        page=a.get("/recover")
        reset=a.post("/recover",data={"csrf":csrf(page.text),"email":email1,"recovery_id":rid,"recovery_key":key,"target":"password","new_credential":"New-secure-password!","confirm":"New-secure-password!"},follow_redirects=False)
        self.assertEqual(reset.status_code,303)
        self.assertEqual(other.get("/",follow_redirects=False).status_code,303)
        self.assertEqual(login(a,email1,credential=PW).status_code,200)
        self.assertEqual(login(a,email1,credential="New-secure-password!").status_code,303)
        with db() as con:
            user=con.execute("SELECT * FROM users WHERE email=?",(email1,)).fetchone()
            self.assertNotEqual(user["password"],"New-secure-password!")
            self.assertNotEqual(user["mpin"],PIN)
            self.assertNotEqual(user["recovery_key"],key)

    def test_rate_limit(self):
        client=TestClient(app)
        for _ in range(5):
            self.assertIn("Incorrect email or credential",login(client,"nonexistent@example.com",credential="wrong").text)
        self.assertIn("Too many attempts",login(client,"nonexistent@example.com",credential="wrong").text)

    def test_public_assets(self):
        client=TestClient(app)
        for path in ("/login","/register","/recover","/static/style.css","/static/app.js"):
            response=client.get(path)
            self.assertEqual(response.status_code,200)
            self.assertIn("Content-Security-Policy",response.headers)


if __name__=="__main__":
    unittest.main(verbosity=2)
