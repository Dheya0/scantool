# /scanner/forms.py

import re

from flask_wtf import FlaskForm
from wtforms import (BooleanField, PasswordField, StringField, SubmitField,
                     TextAreaField)
# [تحسين] استخدام مُحققات WTForms المدمجة حيثما أمكن
from wtforms.validators import (DataRequired, Email, EqualTo, Length, Optional,
                                ValidationError)

from .models import User


# --- [ميزة جديدة] مُحقِّق تعقيد كلمة المرور المشترك ---
def password_complexity(form, field):
    """A custom validator for password complexity."""
    p = field.data
    errors = []
    if len(p) < 8:
        errors.append('يجب أن تكون 8 أحرف على الأقل.')
    if not re.search(r'[A-Z]', p):
        errors.append('يجب أن تحتوي على حرف كبير واحد على الأقل.')
    if not re.search(r'[a-z]', p):
        errors.append('يجب أن تحتوي على حرف صغير واحد على الأقل.')
    if not re.search(r'\d', p):
        errors.append('يجب أن تحتوي على رقم واحد على الأقل.')
    if not re.search(r'[\W_]', p):
        errors.append('يجب أن تحتوي على رمز خاص واحد على الأقل.')

    if errors:
        raise ValidationError(" ".join(errors))


# ========================= Authentication Forms =========================

class RegistrationForm(FlaskForm):
    """Form for users to create a new account."""
    username = StringField('اسم المستخدم', validators=[DataRequired(), Length(min=3, max=30)])
    email = StringField('البريد الإلكتروني', validators=[DataRequired(), Email(), Length(max=120)])
    # [تحسين] استخدام المُحقِّق المشترك
    password = PasswordField('كلمة المرور', validators=[DataRequired(), password_complexity])
    confirm_password = PasswordField('تأكيد كلمة المرور', validators=[DataRequired(), EqualTo('password',
                                                                                              message='يجب أن تتطابق كلمتا المرور.')])
    submit = SubmitField('إنشاء حساب')

    def validate_username(self, username):
        if User.query.filter_by(username=username.data).first():
            raise ValidationError('اسم المستخدم هذا محجوز. الرجاء اختيار اسم آخر.')

    def validate_email(self, email):
        if User.query.filter_by(email=email.data.lower()).first():
            raise ValidationError('هذا البريد الإلكتروني مستخدم بالفعل.')


class LoginForm(FlaskForm):
    """Form for users to log in with either their username or email."""
    identifier = StringField(
        'اسم المستخدم أو البريد الإلكتروني',
        validators=[DataRequired(), Length(min=1, max=120)],
    )
    password = PasswordField('كلمة المرور', validators=[DataRequired()])
    remember_me = BooleanField('تذكرني')
    # [تحسين] حقل الإجابة مطلوب فقط إذا تم عرض السؤال
    captcha_answer = StringField('Captcha Answer')
    submit = SubmitField('تسجيل الدخول')


class TwoFaForm(FlaskForm):
    """Form for 2FA OTP verification."""
    otp = StringField('رمز المصادقة', validators=[
        DataRequired(), Length(min=6, max=6, message="يجب أن يكون الرمز 6 أرقام."),
        # [تحسين] استخدام مُحقِّق WTForms المدمج للأرقام
        # Regexp('^\d{6}$', message="الرمز يجب أن يحتوي على أرقام فقط.") # لم يعد ضروريا مع التحسين في main_routes
    ])
    submit = SubmitField('تحقق')


# ========================= Password Reset Forms =========================

class RequestResetForm(FlaskForm):
    """Form for users to request a password reset link."""
    email = StringField('البريد الإلكتروني', validators=[DataRequired(), Email()])
    submit = SubmitField('أرسل رابط إعادة التعيين')

    # [ملاحظة] عدم وجود validate_email هنا مقصود (لمنع كشف الإيميلات)
    # ويتم التعامل مع المنطق في المسار (route).


class ResetPasswordForm(FlaskForm):
    """Form for users to set a new password."""
    password = PasswordField('كلمة المرور الجديدة', validators=[DataRequired(), password_complexity])
    confirm_password = PasswordField('تأكيد كلمة المرور الجديدة', validators=[DataRequired(), EqualTo('password',
                                                                                                      message='يجب أن تتطابق كلمتا المرور.')])
    submit = SubmitField('تغيير كلمة المرور')


# ========================= Account Management Forms =========================

class ChangePasswordForm(FlaskForm):
    """Form for logged-in users to change their password."""
    current_password = PasswordField('كلمة المرور الحالية', validators=[DataRequired()])
    # [تحسين] استخدام المُحقِّق المشترك
    new_password = PasswordField('كلمة المرور الجديدة', validators=[DataRequired(), password_complexity])
    confirm_new_password = PasswordField('تأكيد كلمة المرور الجديدة', validators=[DataRequired(),
                                                                                  EqualTo('new_password',
                                                                                          message='يجب أن تتطابق كلمتا المرور.')])
    submit = SubmitField('تحديث كلمة المرور')


class DeleteAccountForm(FlaskForm):
    """Form for users to confirm account deletion."""
    password = PasswordField('للتأكيد، يرجى إدخال كلمة المرور الخاصة بك', validators=[DataRequired()])
    submit = SubmitField('أنا أفهم العواقب، احذف حسابي')


# ========================= Other Forms =========================

class ContactForm(FlaskForm):
    """Form for users to send a contact message."""
    name = StringField('الاسم الكامل', validators=[DataRequired(), Length(max=80)])
    email = StringField('بريدك الإلكتروني', validators=[DataRequired(), Email()])
    subject = StringField('الموضوع', validators=[DataRequired(), Length(max=120)])
    message = TextAreaField('الرسالة', validators=[DataRequired(), Length(min=10, max=1000)])
    submit = SubmitField('إرسال الرسالة')

# ========================= Findings Lifecycle (RBVM) =========================

class FindingStatusForm(FlaskForm):
    """تغيير حالة نتيجة واحدة وفق انتقالات دورة الحياة القانونية.

    الخيارات تُبنى ديناميكياً في العرض (المسارات) لأن الانتقالات المسموحة
    تعتمد على الحالة الحالية للنتيجة — وليست قائمة ثابتة.
    """
    status = StringField('الحالة الجديدة', validators=[DataRequired(), Length(max=30)])
    submit = SubmitField('تحديث الحالة')
