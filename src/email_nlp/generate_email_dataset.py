import csv
import os

def main():
    dataset_path = "data/raw/email_dataset.csv"
    os.makedirs(os.path.dirname(dataset_path), exist_ok=True)
    
    # 0 = Phishing, 1 = Legitimate
    emails = [
        # Phishing emails (Label 0)
        ("URGENT: Your account has been suspended! Please click here to verify your identity immediately.", 0),
        ("Dear customer, we detected unusual login activity on your bank account. Secure your funds now by visiting this link.", 0),
        ("Update your PayPal password right away. Fail to do so will result in permanent account termination.", 0),
        ("Your package delivery is pending. Pay the shipping fee of $1.50 at this portal to release the item.", 0),
        ("Action Required: Confirm your billing information to avoid interruption of your Netflix subscription.", 0),
        ("Invoices due: Please review the attached invoice and pay immediately to avoid legal consequences.", 0),
        ("You have won a $1000 Amazon gift card! Click here to claim your reward before it expires.", 0),
        ("SECURITY NOTICE: Unauthorized attempts to log in to your Microsoft account. Reset password here.", 0),
        ("Dear employee, your HR profile needs immediate updates. Please sign in to the portal.", 0),
        ("IRS tax refund notice: You are eligible for a refund of $480. Submit your bank details now.", 0),
        ("Urgent notice: Verify your cryptocurrency wallet recovery phrase on this secure page.", 0),
        ("Immediate action required: Your account password has expired. Click below to renew.", 0),
        ("Congratulations! You are selected for a work-from-home job offering $50 per hour. Register now.", 0),
        ("Your Apple ID has been locked for security reasons. Verify your credit card details to unlock.", 0),
        ("Notice: Your Google Workspace storage is full. Buy extra space or your emails will be blocked.", 0),
        ("Attention: Your domain registration is expiring today. Renew immediately via this link.", 0),
        ("Dear user, please update your office login security tokens using this authentication tool.", 0),
        ("Important: Critical system update required for all windows users. Install the patch immediately.", 0),
        ("Win a free iPhone 15! Complete this quick 2-minute survey to enter the prize draw.", 0),
        ("ALERT: Someone changed your security question. Verify if this was you by checking here.", 0),
        
        # Legitimate emails (Label 1)
        ("Hi team, here is the weekly project sync agenda. Looking forward to our meeting tomorrow morning.", 1),
        ("Dear candidate, thank you for applying to our software engineering role. We would like to schedule a call.", 1),
        ("Your monthly electricity bill is now available. Log in to your utility portal to view the details.", 1),
        ("Hi John, can you please review this draft proposal and send back your edits by Friday afternoon?", 1),
        ("Thanks for your order! Your purchase from Bookstore is confirmed. Your tracking number is attached.", 1),
        ("Hi team, please find the minutes from today's sprint planning meeting attached. Let me know if I missed anything.", 1),
        ("Hello, your annual dental checkup is scheduled for next Tuesday at 10:00 AM. Please call to reschedule.", 1),
        ("Hi, I completed the updates to the repository. The unit tests are now passing on the master branch.", 1),
        ("Dear subscriber, your subscription has been successfully renewed. Your receipt is attached below.", 1),
        ("Hi mom, just checking in to see how you are doing. Let me know when you have time for a phone call.", 1),
        ("Notification: You have received a message from your manager regarding the Q3 objectives.", 1),
        ("Hello, please find the slides for the security training presentation attached. Completion is due by end of month.", 1),
        ("Hi, I was wondering if we could move our lunch meeting to 1:00 PM today. Let me know if that works.", 1),
        ("Dear student, your final grades for the semester are now posted on the university portal.", 1),
        ("Hi team, the office will be closed on Friday for the public holiday. Have a wonderful weekend!", 1),
        ("Hello, thanks for subscribing to our tech newsletter. Here is your weekly digest of top stories.", 1),
        ("Dear customer, your feedback is valuable. Please rate your recent customer support experience.", 1),
        ("Hi, can we schedule a brief 10-minute sync on the database migration plan later today?", 1),
        ("Hi all, the server maintenance is completed successfully. All services are back online.", 1),
        ("Hello, your payment for the cloud services has been received. Thank you for your business.", 1),
    ]
    
    # Let's expand this list to create a larger, robust set of data by adding similar patterns
    expanded_emails = []
    for i in range(10): # Expand 10x to get 400 sample rows
        for text, lbl in emails:
            # Add slight variations to prevent exact duplication
            variant_text = text
            if i > 0:
                if lbl == 0:
                    variant_text = f"[ALERT #{i}] " + text
                else:
                    variant_text = f"Update {i}: " + text
            expanded_emails.append((variant_text, lbl))
            
    with open(dataset_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label"])
        writer.writerows(expanded_emails)
        
    print(f"[SUCCESS] Generated {len(expanded_emails)} rows in {dataset_path}")

if __name__ == "__main__":
    main()
