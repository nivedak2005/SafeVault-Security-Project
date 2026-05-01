import unittest
import requests
from requests.auth import HTTPBasicAuth

# Note: Ensure the app is running locally before executing these tests
class TestSafeVaultSecurity(unittest.TestCase):
    BASE_URL = "http://127.0.0.1:5000"

    def test_sql_injection_prevention(self):
        # Attempting SQL Injection in username field
        malicious_user = "' OR '1'='1"
        response = requests.get(f"{self.BASE_URL}/vault", auth=HTTPBasicAuth(malicious_user, 'any_pass'))
        self.assertEqual(response.status_code, 401, "Security alert: Potential SQL Injection!")

    def test_rbac_enforcement(self):
        # Attempting admin action as a regular user
        response = requests.post(
            f"{self.BASE_URL}/admin/delete", 
            auth=HTTPBasicAuth('user1', 'password123'),
            json={"id": 1}
        )
        self.assertEqual(response.status_code, 403, "Security alert: RBAC bypass detected!")

    def test_unauthenticated_access(self):
        # Accessing vault without credentials
        response = requests.get(f"{self.BASE_URL}/vault")
        self.assertEqual(response.status_code, 401, "Security alert: Unauthenticated access permitted!")

if __name__ == '__main__':
    unittest.main()
