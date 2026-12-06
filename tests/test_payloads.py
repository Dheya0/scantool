"""[V8] اختبارات ترسانة الحمولات — الصحة البنيوية + التكامل مع الوحدات.

تضمن هذه الاختبارات أن كل فئة في payloads.json:
  1. صالحة البنية (الحقول الإلزامية موجودة).
  2. أسماء الحمولات فريدة داخل فئتها.
  3. كل فئة جديدة تُستهلك فعلاً بوحدة واحدة على الأقل (لا حمولات ميتة)،
     وكل فئة تستهلكها وحدة موجودة فعلاً (لا مراجع معلقة).
"""

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PAYLOADS_FILE = REPO_ROOT / 'payloads' / 'payloads.json'
MODULES_DIR = REPO_ROOT / 'scanner' / 'modules'

REQUIRED_KEYS = {'name', 'cwe'}
VALUE_KEYS = ('value', 'value_true')
# فئة nosql تحمل الحمولة كزوج (operator, operand) بدل value — حامل شرعي أيضاً
OPERATOR_KEYS = ('operator', 'operand')


def load_payloads():
    with open(PAYLOADS_FILE, 'r', encoding='utf-8') as f:
        return json.load(f)


def module_sources():
    """يجمع نصوص ملفات وحدات الفحص (لربط الفئات بالمستهلكين نصياً)."""
    texts = {}
    for py in MODULES_DIR.glob('*.py'):
        if py.name != '__init__.py':
            texts[py.name] = py.read_text(encoding='utf-8')
    return texts


def consumed_categories(sources):
    """الفئات المستهلكة: كل payloads.get('X') في شيفرة الوحدات."""
    categories = set()
    pattern = re.compile(r"payloads\.get\(\s*['\"]([a-z_]+)['\"]")
    for text in sources.values():
        categories.update(pattern.findall(text))
    return categories


def test_payloads_file_is_valid_json():
    payloads = load_payloads()
    assert isinstance(payloads, dict) and len(payloads) >= 10


def test_every_payload_has_required_fields():
    payloads = load_payloads()
    problems = []
    for category, entries in payloads.items():
        assert isinstance(entries, list), f"{category}: يجب أن تكون قائمة"
        for entry in entries:
            missing = REQUIRED_KEYS - set(entry)
            if missing:
                problems.append(f"{category}/{entry.get('name', '?')}: ينقص {missing}")
            if not any(k in entry for k in VALUE_KEYS) and not all(k in entry for k in OPERATOR_KEYS):
                problems.append(f"{category}/{entry.get('name', '?')}: لا يحمل value/value_true أو operator+operand")
    assert not problems, "\n".join(problems)


def test_payload_names_unique_per_category():
    payloads = load_payloads()
    for category, entries in payloads.items():
        names = [e.get('name') for e in entries]
        assert len(names) == len(set(names)), f"أسماء مكررة في {category}"


def test_all_consumed_categories_exist():
    """كل فئة تستدعيها وحدة موجودة في الملف (لا مراجع معلقة)."""
    payloads = load_payloads()
    consumed = consumed_categories(module_sources())
    missing = consumed - set(payloads)
    assert not missing, f"فئات مستهلكة غير موجودة في payloads.json: {missing}"


def test_v8_categories_are_consumed():
    """فئات V8 الجديدة تُستهلك فعلاً (لا حمولات ميتة)."""
    payloads = load_payloads()
    sources = module_sources()
    consumed = consumed_categories(sources)
    for category in ('graphql', 'jwt', 'request_smuggling', 'cache_poisoning'):
        assert category in payloads, f"فئة {category} مفقودة من payloads.json"
        assert category in consumed, f"فئة {category} لا تستهلكها أي وحدة (حمولات ميتة)"


def test_arabic_context_xss_payloads_present():
    """الإبداع الإقليمي: حمولات السياق العربي (bidi/RTL) موجودة."""
    xss = load_payloads()['xss']
    arabic = [p for p in xss if p.get('type') == 'arabic-context']
    assert len(arabic) >= 3, "ينبغي توفر 3+ حمولات سياق عربي على الأقل"
    bidi = [p for p in arabic if '\u202e' in p['value']]
    assert bidi, "حمولة Bidi Override (U+202E) مفقودة"


def test_no_duplicate_json_keys():
    """التأكد من أن الملف لا يحوي مفاتيح مكررة (JSON صارم)."""
    raw = PAYLOADS_FILE.read_text(encoding='utf-8')
    data = json.loads(raw)  # json.loads يقبل المكرر بصمت؛ نفحص يدوياً
    top = re.findall(r'^  "([a-z_]+)":', raw, re.M)
    assert len(top) == len(set(top)), "مفاتيح فئات مكررة في payloads.json"
    assert isinstance(data, dict)
