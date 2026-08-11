from src.email_nlp.nlp_classifier import (
    load_nlp_model_bundle,
    predict_email_text,
)

bundle = load_nlp_model_bundle()

email = """
Subject: Team Meeting

Hello Team,

Today's project review meeting starts at 3 PM.

Meeting Link:

https://meet.google.com

Thank you.
"""

result = predict_email_text(email, bundle)

print("=" * 50)
print(result)
print("=" * 50)