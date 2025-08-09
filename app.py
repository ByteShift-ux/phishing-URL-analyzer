from flask import Flask, request, render_template
from modules.typosquatting import check_typosquatting
from modules.domain_age import check_domain_age
from modules.ip_check import check_ip_in_url
from modules.ssl_check import check_ssl
from modules.heuristic_check import check_heuristics
import os
from datetime import datetime
import re

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        url = request.form.get('url')
        # Run all checks
        results = [
            check_typosquatting(url),
            check_domain_age(url),
            check_ip_in_url(url),
            check_ssl(url),
            check_heuristics(url)
        ]
        # Process SSL result for user-friendly message
        for result in results:
            if result['name'] == 'SSL':
                details = result['details'].lower()
                if any(err in details for err in ['connection error', 'name resolution', 'ssl error', 'timeout']):
                    print(f"Processing SSL error for {url}: {result['details']}")
                    result['details'] = "Unable to verify SSL certificate due to connection issues."
        # Calculate total score
        total_score = min(sum(r['score'] for r in results), 100)
        # Determine safety recommendation
        if total_score <= 30:
            safety_recommendation = {
                'status': 'Looks safe!',
                'message': 'This website seems okay to visit.',
                'color': 'text-green-600'
            }
        elif total_score <= 60:
            safety_recommendation = {
                'status': 'Be careful!',
                'message': 'This website might have some risks. Use it at your own risk.',
                'color': 'text-yellow-600'
            }
        else:
            safety_recommendation = {
                'status': 'Stay away!',
                'message': 'This website could be dangerous. We recommend not using it.',
                'color': 'text-red-600'
            }
        # Generate module-specific suggestions
        suggestions = []
        for result in results:
            if result['name'] == 'Typosquatting' and result['score'] > 0:
                suggestions.append(f"Double-check the website’s spelling. It looks similar to {result['details'].split('Similar to ')[1]}.")
            elif result['name'] == 'Domain Age' and result['score'] > 0:
                suggestions.append("This website is new or has issues. Be cautious and verify its trustworthiness.")
            elif result['name'] == 'IP in URL' and result['score'] > 0:
                suggestions.append("This URL uses an IP address instead of a name. Avoid entering personal info.")
            elif result['name'] == 'SSL' and result['score'] > 0:
                suggestions.append("This website lacks a secure connection. Don’t share sensitive details.")
            elif result['name'] == 'Heuristics' and result['score'] > 0:
                suggestions.append("This URL looks suspicious. Avoid clicking links or logging in.")
        if not suggestions:
            suggestions = ['No specific issues found. Always stay cautious online.']
        # Prepare result for template
        result = {
            'url': url,
            'score': total_score,
            'details': results,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'safety_recommendation': safety_recommendation,
            'suggestions': suggestions
        }
        # Generate report
        report_path = generate_report(url, result)
        if report_path:
            print(f"Report saved at: static/{report_path}")
        else:
            print("Failed to generate report")
        return render_template('results.html', result=result, report_path=report_path)
    return render_template('index.html')

def generate_report(url, result):
    report_dir = 'static/reports'
    os.makedirs(report_dir, exist_ok=True)
    # Clean URL for filename
    safe_url = re.sub(r'[^\w\-\.]', '_', url.replace('http://', '').replace('https://', '')).strip('_')
    report_file = f"{report_dir}/report_{safe_url}.txt"
    try:
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write("🌐 Phishing URL Safety Report 🌐\n\n")
            f.write(f"🔍 Website Checked: {url}\n")
            f.write(f"📅 Date & Time: {result['timestamp']}\n")
            f.write(f"📊 Risk Score: {result['score']}/100\n")
            f.write(f"🔔 Safety Verdict: {result['safety_recommendation']['status']} - {result['safety_recommendation']['message']}\n")
            f.write("\nℹ️ Understanding Your Score:\n")
            f.write("✅ 0–30: Safe! You can visit this website.\n")
            f.write("⚠️ 31–60: Caution! There might be risks.\n")
            f.write("🚫 61–100: Danger! Avoid this website.\n")
            f.write("\n🔎 Detailed Findings:\n")
            for check in result['details']:
                f.write(f"• {check['name']}: {check['details']} (Score: {check['score']})\n")
            f.write("\n🛡️ Safety Tips:\n")
            for suggestion in result['suggestions']:
                f.write(f"✅ {suggestion}\n")
            f.write("\n📝 Note: Generated by Team B’s Phishing URL Analyzer. Stay safe online! 😊\n")
        return f"reports/report_{safe_url}.txt"
    except Exception as e:
        print(f"Error generating report: {e}")
        return None

if __name__ == '__main__':
    app.run(debug=True)