import unittest

from backend.detectors import analyze_sms, analyze_url, classify_network_event, is_payment_related


class DetectorTests(unittest.TestCase):
    def test_url_rejects_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_url("not a url with spaces")
        with self.assertRaises(ValueError):
            analyze_url("https://example.com:invalid")

    def test_url_flags_deceptive_structure(self):
        result = analyze_url("http://secure-login.account-verify.example.com/claim")
        self.assertIn(result["category"], {"Suspicious", "Malicious"})
        self.assertTrue(result["reasons"])

    def test_sms_flags_otp_and_payment_pressure(self):
        result = analyze_sms("Urgent! Share your OTP to receive this UPI refund now.")
        self.assertEqual(result["category"], "Fraudulent")
        self.assertTrue(result["payment_related"])

    def test_sms_does_not_overstate_neutral_message(self):
        result = analyze_sms("Your appointment is confirmed for tomorrow.")
        self.assertEqual(result["category"], "Safe")

    def test_network_classification_is_explicitly_simulated(self):
        result = classify_network_event({
            "id": "test", "source": "unknown", "destination": "sample.test",
            "port": 3389, "connection_count": 25, "bytes_sent": 6000000,
            "timestamp": "now",
        })
        self.assertEqual(result["category"], "Suspicious")
        self.assertIn("Simulated", result["explanation"])

    def test_payment_detection_is_awareness_only(self):
        self.assertTrue(is_payment_related("Approve this UPI collect request"))
        self.assertFalse(is_payment_related("See you at the park"))


if __name__ == "__main__":
    unittest.main()
