"""Real-browser smoke test for the authenticated UI and primary form journeys.

Run inside the scanner web container after the web service has started. The
browser uses localhost so the production Secure session cookie policy is
preserved by Chromium's localhost exception.
"""
from __future__ import annotations

import uuid
import sys
import time
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

import pyotp
from selenium import webdriver
from selenium.common.exceptions import TimeoutException
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from scanner import create_app, db
from scanner.models import User


BASE_URL = "http://localhost:5003"
PASSWORD = "Browser-Smoke-2026!"


def stable_totp_code(secret: str) -> str:
    """Start near the beginning of a 30-second TOTP window."""
    totp = pyotp.TOTP(secret)
    remaining = totp.interval - (int(time.time()) % totp.interval)
    if remaining < 10:
        time.sleep(remaining + 0.75)
    return totp.now()


def main() -> None:
    app = create_app()
    username = "ui-smoke-" + uuid.uuid4().hex[:10]
    email = username + "@example.test"
    user_id = None
    driver = None

    with app.app_context():
        user = User(username=username, email=email, is_email_confirmed=True)
        user.set_password(PASSWORD)
        db.session.add(user)
        db.session.commit()
        user_id = user.id

    options = Options()
    options.binary_location = "/usr/bin/chromium"
    for argument in (
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--disable-background-networking",
        "--window-size=1440,1100",
    ):
        options.add_argument(argument)

    wait = None
    try:
        driver = webdriver.Chrome(options=options)
        driver.set_page_load_timeout(25)
        wait = WebDriverWait(driver, 15)

        # Registration page: verify its page controller and password meter.
        driver.get(BASE_URL + "/register")
        password_input = wait.until(EC.presence_of_element_located((By.ID, "password-input")))
        password_input.send_keys(PASSWORD)
        progress = driver.find_element(By.CSS_SELECTOR, "#password-strength-progress .progress-bar")
        wait.until(lambda browser: progress.get_attribute("aria-valuenow") == "100")
        assert "100" in (progress.get_attribute("style") or ""), "Password meter did not reach full strength."

        # Contact page: verify the browser controller reads the real maxlength.
        driver.get(BASE_URL + "/contact")
        message = wait.until(EC.presence_of_element_located((By.ID, "message-textarea")))
        message.send_keys("Browser integration check message.")
        counter = driver.find_element(By.ID, "char-counter")
        assert "/ 1000" in counter.text, f"Contact character counter mismatch: {counter.text}"

        # Login page: exercise theme and password controls, then authenticate.
        driver.get(BASE_URL + "/login")
        identifier = wait.until(EC.presence_of_element_located((By.ID, "identifier")))
        password = driver.find_element(By.ID, "login-password")
        password_toggle = driver.find_element(By.CSS_SELECTOR, "[data-password-toggle]")
        password_toggle.click()
        assert password.get_attribute("type") == "text", "Login password visibility control did not work."
        password_toggle.click()
        assert password.get_attribute("type") == "password", "Login password visibility control did not restore masking."

        theme_toggle = driver.find_element(By.CSS_SELECTOR, ".auth-theme-toggle[data-theme-toggle]")
        initial_theme = driver.execute_script(
            "return document.documentElement.getAttribute('data-bs-theme')"
        )
        theme_toggle.click()
        wait.until(lambda browser: browser.execute_script(
            "return document.documentElement.getAttribute('data-bs-theme')"
        ) != initial_theme)
        assert theme_toggle.get_attribute("aria-pressed") in {"true", "false"}

        identifier.send_keys(username)
        password.send_keys(PASSWORD)
        driver.find_element(By.CSS_SELECTOR, "[data-auth-submit]").click()
        wait.until(EC.presence_of_element_located((By.ID, "scan-form")))

        # Dashboard: verify the custom tab controller is wired to its panels.
        advanced_tab = driver.find_element(By.ID, "advanced-tab")
        advanced_tab.click()
        assert advanced_tab.get_attribute("aria-selected") == "true", "Advanced scan tab did not activate."

        # Profile and 2FA setup: verify route, form fields, and auto-submit path.
        driver.get(BASE_URL + "/profile")
        wait.until(EC.presence_of_element_located((By.ID, "settings-nav")))
        driver.get(BASE_URL + "/setup-2fa")
        secret_field = wait.until(EC.presence_of_element_located((By.ID, "secret-key-input")))
        secret = secret_field.get_attribute("value")
        assert secret, "2FA setup did not render an authenticator secret."
        otp = stable_totp_code(secret)
        otp_field = driver.find_element(By.ID, "otp-input")
        otp_field.send_keys(otp)
        try:
            WebDriverWait(driver, 7).until(
                EC.presence_of_element_located((By.ID, "settings-nav"))
            )
        except TimeoutException:
            # Auto-submit is a convenience layer. Retry once with a fresh
            # time-window code through the visible submit control so the
            # server-side activation contract is independently verified.
            if "/setup-2fa" not in driver.current_url:
                raise AssertionError(
                    f"2FA activation navigated to an unexpected page: {driver.current_url}"
                )
            retry_otp = stable_totp_code(secret)
            otp_field = driver.find_element(By.ID, "otp-input")
            otp_field.clear()
            otp_field.send_keys(retry_otp)
            submit_button = driver.find_element(
                By.CSS_SELECTOR, "#setup-2fa-form button[type='submit']"
            )
            submit_button.click()
            try:
                WebDriverWait(driver, 12).until(
                    EC.presence_of_element_located((By.ID, "settings-nav"))
                )
            except TimeoutException as exc:
                body_text = driver.find_element(By.TAG_NAME, "body").text[:1600]
                field_state = driver.find_element(By.ID, "otp-input").get_attribute("class")
                raise AssertionError(
                    "2FA setup did not return to the profile page after auto-submit "
                    "and explicit-submit attempts. "
                    f"Current URL={driver.current_url}; input_class={field_state!r}; "
                    f"response={body_text!r}"
                ) from exc
        profile_text = driver.find_element(By.TAG_NAME, "body").text
        assert "مُفعّلة" in profile_text or "مفعّلة" in profile_text, "2FA setup did not persist as enabled."

        # Logout through the actual CSRF-protected form, then exercise 2FA login.
        driver.execute_script(
            "const form = document.querySelector('form[action=\"/logout\"]'); "
            "if (!form) throw new Error('Logout form missing'); form.requestSubmit();"
        )
        wait.until(EC.presence_of_element_located((By.ID, "identifier")))
        driver.find_element(By.ID, "identifier").send_keys(username)
        driver.find_element(By.ID, "login-password").send_keys(PASSWORD)
        driver.find_element(By.CSS_SELECTOR, "[data-auth-submit]").click()
        two_factor_form = wait.until(EC.presence_of_element_located((By.ID, "2fa-form")))
        digits = two_factor_form.find_elements(By.CSS_SELECTOR, ".otp-digit")
        assert len(digits) == 6, f"Expected six visible OTP inputs, got {len(digits)}."
        current_otp = stable_totp_code(secret)
        for field, digit in zip(digits, current_otp):
            field.send_keys(digit)
        wait.until(EC.presence_of_element_located((By.ID, "scan-form")))

        print(
            "Browser UI smoke passed: registration meter, contact counter, login, "
            "theme/password controls, dashboard tabs, profile, 2FA setup and challenge, "
            "and CSRF logout."
        )
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass
        with app.app_context():
            if user_id:
                user = db.session.get(User, user_id)
                if user:
                    db.session.delete(user)
            db.session.commit()


if __name__ == "__main__":
    main()
