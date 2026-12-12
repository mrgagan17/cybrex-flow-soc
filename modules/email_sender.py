import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from config import Config

def send_email(to_email, subject, body_html):
    """
    Sends an email using the SMTP configuration in Config.
    If credentials are not configured, it logs to console and returns False.
    """
    if not Config.SMTP_USER or not Config.SMTP_PASSWORD:
        # Log simulator as diagnostic fallback
        clean_body = body_html.replace('<br>', '\n').replace('<br/>', '\n').replace('<strong>', '').replace('</strong>', '')
        print(f"\n[EMAIL SIMULATOR - NOT CONFIG] To: {to_email}", flush=True)
        print(f"[EMAIL SIMULATOR - NOT CONFIG] Subject: {subject}", flush=True)
        print(f"[EMAIL SIMULATOR - NOT CONFIG] Body:\n{clean_body}\n", flush=True)
        return False, "SMTP server is not configured. Please set up your credentials under 'SMTP Configuration' in Settings."
        
    try:
        msg = MIMEMultipart()
        msg['From'] = Config.SMTP_FROM or Config.SMTP_USER
        msg['To'] = to_email
        msg['Subject'] = subject
        
        msg.attach(MIMEText(body_html, 'html'))
        
        server = smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT)
        if str(Config.SMTP_USE_TLS) == 'True' or Config.SMTP_USE_TLS is True:
            server.starttls()
            
        server.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
        server.sendmail(msg['From'], to_email, msg.as_string())
        server.quit()
        return True, "Email sent successfully"
    except Exception as e:
        print(f"Error sending email: {e}", flush=True)
        return False, f"Failed to send email: {str(e)}"

def test_smtp_connection(server_host, port, user, password, smtp_from, use_tls, to_email):
    """
    Tests SMTP connection and sends a test email to the specified recipient.
    """
    try:
        msg = MIMEMultipart()
        msg['From'] = smtp_from or user
        msg['To'] = to_email
        msg['Subject'] = "Cybrex Flow - SMTP Connection Test"
        
        body_html = "<h3>SMTP Connection Test</h3><p>This is a test email from Cybrex Flow to verify your SMTP settings. If you received this, your SMTP configuration is correct!</p>"
        msg.attach(MIMEText(body_html, 'html'))
        
        server = smtplib.SMTP(server_host, int(port))
        if str(use_tls) == 'True' or use_tls is True:
            server.starttls()
            
        server.login(user, password)
        server.sendmail(msg['From'], to_email, msg.as_string())
        server.quit()
        return True, "SMTP connection and test email sent successfully!"
    except Exception as e:
        return False, f"Failed to send email: {str(e)}"

