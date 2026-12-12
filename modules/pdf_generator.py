import os
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from config import Config

def get_db_connection():
    return Config.get_db_connection()

def create_incident_report_pdf(alert_id):
    """
    Compiles a comprehensive ReportLab PDF report containing:
    - Incident & Alert metadata
    - Threat Summary & Scores
    - AI Root Cause Analysis
    - Prevention Actions executed
    - Technical Mitigation Steps
    Saves to: Config.REPORTS_FOLDER / incident_report_{alert_id}.pdf
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Query alert details
    cursor.execute('''
        SELECT ta.*, le.source_ip, le.destination_ip, le.username, le.log_type, le.raw_content, le.timestamp as log_ts
        FROM threat_alerts ta
        JOIN log_entries le ON ta.log_id = le.log_id
        WHERE ta.alert_id = ?
    ''', (alert_id,))
    alert_row = cursor.fetchone()
    
    if not alert_row:
        conn.close()
        raise ValueError(f"Alert ID {alert_id} not found in database.")
        
    # Query incident details
    cursor.execute("SELECT * FROM incident_reports WHERE alert_id = ?", (alert_id,))
    incident_row = cursor.fetchone()
    
    conn.close()
    
    # PDF Output setup
    pdf_path = os.path.join(Config.REPORTS_FOLDER, f"incident_report_{alert_id}.pdf")
    doc = SimpleDocTemplate(pdf_path, pagesize=letter,
                            rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    story = []
    
    # Styling
    styles = getSampleStyleSheet()
    
    # Custom colors
    PRIMARY = colors.HexColor("#1e293b")  # Dark slate
    SECONDARY = colors.HexColor("#0f172a") # Darker slate
    TEXT_COLOR = colors.HexColor("#334155")
    ACCENT_RED = colors.HexColor("#b91c1c") # Alert Red
    
    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=22,
        textColor=PRIMARY,
        spaceAfter=15
    )
    
    h2_style = ParagraphStyle(
        'Heading2_Custom',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        textColor=PRIMARY,
        spaceBefore=15,
        spaceAfter=8,
        borderColor=PRIMARY,
        borderWidth=0.5,
        borderRadius=2,
        borderPadding=3
    )
    
    body_style = ParagraphStyle(
        'BodyText_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        textColor=TEXT_COLOR,
        leading=14,
        spaceAfter=8
    )
    
    bold_body_style = ParagraphStyle(
        'BoldBodyText',
        parent=body_style,
        fontName='Helvetica-Bold'
    )
    
    code_style = ParagraphStyle(
        'CodeText',
        parent=styles['Code'],
        fontSize=8,
        textColor=colors.HexColor("#1e293b"),
        backColor=colors.HexColor("#f1f5f9"),
        borderColor=colors.HexColor("#cbd5e1"),
        borderWidth=0.5,
        borderPadding=5,
        spaceAfter=10
    )
    
    # Title Block
    story.append(Paragraph("SME SECURITY OPERATIONS CENTER (SOC)", bold_body_style))
    story.append(Paragraph("AUTOMATED INCIDENT RESPONSE REPORT", title_style))
    story.append(Spacer(1, 10))
    
    # Metadata Table
    meta_data = [
        [Paragraph("Report ID:", bold_body_style), Paragraph(f"INC-{incident_row['report_id'] if incident_row else alert_id}", body_style),
         Paragraph("Generated At:", bold_body_style), Paragraph(datetime.now().strftime('%Y-%m-%d %H:%M:%S'), body_style)],
        [Paragraph("Alert ID:", bold_body_style), Paragraph(str(alert_id), body_style),
         Paragraph("Log Timestamp:", bold_body_style), Paragraph(str(alert_row['log_ts']), body_style)],
        [Paragraph("Source IP:", bold_body_style), Paragraph(alert_row['source_ip'], body_style),
         Paragraph("Destination IP:", bold_body_style), Paragraph(alert_row['destination_ip'] or 'N/A', body_style)],
        [Paragraph("User Affected:", bold_body_style), Paragraph(alert_row['username'] or 'N/A', body_style),
         Paragraph("Log Source Type:", bold_body_style), Paragraph(alert_row['log_type'], body_style)]
    ]
    
    t_meta = Table(meta_data, colWidths=[100, 160, 100, 160])
    t_meta.setStyle(TableStyle([
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('LINEBELOW', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 15))
    
    # Threat Metrics Table
    severity = alert_row['severity']
    score = alert_row['threat_score']
    
    metric_data = [
        [Paragraph("Risk Score:", bold_body_style), Paragraph(f"<b>{score}/100</b>", bold_body_style),
         Paragraph("Severity Level:", bold_body_style), Paragraph(f"<font color='red'><b>{severity}</b></font>" if severity in ['High', 'Critical'] else f"<b>{severity}</b>", bold_body_style)]
    ]
    t_metrics = Table(metric_data, colWidths=[100, 160, 100, 160])
    t_metrics.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f8fafc")),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#cbd5e1")),
    ]))
    story.append(t_metrics)
    story.append(Spacer(1, 15))
    
    # Log Payload Section
    story.append(Paragraph("1. Raw Log Payload Captured", h2_style))
    story.append(Paragraph(alert_row['raw_content'].replace('\n', '<br/>'), code_style))
    
    # AI Threat Analysis Explainer Section
    story.append(Paragraph("2. AI-Powered Threat Intelligence Analysis", h2_style))
    explanation_text = alert_row['ai_explanation'] or "No explanation generated."
    
    # Clean up formatting for ReportLab compatibility
    explanation_text = explanation_text.replace('\n', '<br/>')
    explanation_text = explanation_text.replace('### THREAT EXPLANATION', '<b>THREAT EXPLANATION</b>')
    explanation_text = explanation_text.replace('### ROOT CAUSE ANALYSIS', '<b>ROOT CAUSE ANALYSIS</b>')
    explanation_text = explanation_text.replace('### IMPACT ANALYSIS', '<b>IMPACT ANALYSIS</b>')
    explanation_text = explanation_text.replace('### RECOMMENDED ACTIONS', '<b>RECOMMENDED ACTIONS</b>')
    import re
    explanation_text = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', explanation_text)
    
    story.append(Paragraph(explanation_text, body_style))
    story.append(Spacer(1, 10))
    
    # SOAR Actions Executed
    story.append(Paragraph("3. Automated Security Prevention Actions Executed", h2_style))
    
    action_text = "<b>No automated action was taken (Threat Score below prevention threshold).</b>"
    if score >= Config.AUTO_PREVENT_THRESHOLD:
        actions = []
        if alert_row['source_ip'] and alert_row['source_ip'] not in ['0.0.0.0', '127.0.0.1']:
            actions.append(f"• Ingress Firewall Block Rule deployed for IP: <b>{alert_row['source_ip']}</b>")
        if alert_row['username'] and alert_row['username'] not in ['unknown', 'root', 'admin']:
            actions.append(f"• User Account lock status flagged to locked: <b>{alert_row['username']}</b>")
        actions.append("• Registered Security Incident Alert and compiled diagnostic details.")
        action_text = "<br/>".join(actions)
        
    story.append(Paragraph(action_text, body_style))
    story.append(Spacer(1, 10))
    
    # SOC Recommendations
    story.append(Paragraph("4. Technical Recommendations & Mitigations", h2_style))
    recs = incident_row['recommendations'] if incident_row else "1. Review server security settings.\n2. Enable security logs monitoring."
    recs_formatted = recs.replace('\n', '<br/>')
    story.append(Paragraph(recs_formatted, body_style))
    
    # Build Document
    doc.build(story)
    return pdf_path
