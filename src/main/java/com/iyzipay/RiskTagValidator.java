package com.iyzipay;

import org.apache.commons.lang3.StringUtils;

import java.util.*;
import java.util.regex.Pattern;

public final class RiskTagValidator {

    private RiskTagValidator() {
    }

    private static final Set<String> WHITELIST_TAGS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "risk_level",
            "risk_score",
            "device_id",
            "device_fingerprint",
            "ip_address",
            "user_agent",
            "referer",
            "session_id",
            "customer_id",
            "customer_type",
            "account_age",
            "order_frequency",
            "payment_history",
            "geo_location",
            "country_code",
            "city",
            "zip_code",
            "shipping_method",
            "billing_shipping_match",
            "card_holder_match",
            "velocity_check",
            "anomaly_score",
            "behavior_score",
            "transaction_risk",
            "fraud_pattern",
            "blacklist_hit",
            "whitelist_hit",
            "graylist_hit",
            "kyc_verified",
            "aml_check",
            "sanctions_check",
            "pep_check",
            "sdn_check",
            "channel_source",
            "app_version",
            "sdk_version",
            "os_type",
            "os_version",
            "browser_type",
            "browser_version",
            "screen_resolution",
            "timezone",
            "language",
            "merchant_tag_1",
            "merchant_tag_2",
            "merchant_tag_3",
            "merchant_tag_4",
            "merchant_tag_5",
            "custom_tag_1",
            "custom_tag_2",
            "custom_tag_3",
            "custom_tag_4",
            "custom_tag_5",
            "payment_initiation_channel",
            "authentication_method",
            "authentication_level",
            "biometric_verified",
            "two_factor_enabled",
            "login_duration",
            "login_count_24h",
            "password_change_days",
            "email_verified",
            "phone_verified",
            "address_verified",
            "identity_verified",
            "business_type",
            "industry_category",
            "seller_rating",
            "product_category",
            "product_risk_level",
            "digital_goods",
            "physical_goods",
            "gift_card",
            "prepaid_card",
            "virtual_currency",
            "cross_border",
            "currency_conversion",
            "dynamic_currency_conversion",
            "installment_risk",
            "recurring_payment",
            "subscription_id",
            "trial_period",
            "auto_renewal",
            "moto_transaction",
            "cnp_transaction",
            "card_present",
            "contactless",
            "tokenized",
            "wallet_type",
            "qr_code_payment",
            "nfc_payment"
    )));

    private static final Pattern VALID_KEY_PATTERN = Pattern.compile("^[a-zA-Z0-9_]{1,64}$");
    private static final Pattern VALID_VALUE_PATTERN = Pattern.compile("^[\\x20-\\x7E\\u4e00-\\u9fa5]*$");

    private static final Pattern SENSITIVE_ID_CARD = Pattern.compile("\\b\\d{17}[\\dXx]\\b");
    private static final Pattern SENSITIVE_PHONE = Pattern.compile("\\b1[3-9]\\d{9}\\b");
    private static final Pattern SENSITIVE_BANK_CARD = Pattern.compile("\\b\\d{13,19}\\b");
    private static final Pattern SENSITIVE_EMAIL = Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Z|a-z]{2,}\\b");

    private static final int MAX_TAG_COUNT = 50;
    private static final int MAX_KEY_LENGTH = 64;
    private static final int MAX_VALUE_LENGTH = 256;
    private static final int MAX_TOTAL_LENGTH = 8192;

    public static Map<String, String> validateAndSanitize(Map<String, String> riskTags) {
        if (riskTags == null || riskTags.isEmpty()) {
            return new LinkedHashMap<>();
        }

        Map<String, String> result = new LinkedHashMap<>();
        int totalLength = 0;
        int tagCount = 0;

        for (Map.Entry<String, String> entry : riskTags.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();

            if (StringUtils.isBlank(key)) {
                continue;
            }

            if (tagCount >= MAX_TAG_COUNT) {
                break;
            }

            String sanitizedKey = sanitizeKey(key);
            if (sanitizedKey == null) {
                continue;
            }

            if (!WHITELIST_TAGS.contains(sanitizedKey)) {
                continue;
            }

            String sanitizedValue = sanitizeValue(value);
            if (sanitizedValue == null) {
                continue;
            }

            int entryLength = sanitizedKey.length() + sanitizedValue.length();
            if (totalLength + entryLength > MAX_TOTAL_LENGTH) {
                continue;
            }

            result.put(sanitizedKey, sanitizedValue);
            totalLength += entryLength;
            tagCount++;
        }

        return result;
    }

    public static Set<String> getWhitelistTags() {
        return WHITELIST_TAGS;
    }

    public static String toSignatureString(Map<String, String> riskTags) {
        if (riskTags == null || riskTags.isEmpty()) {
            return "";
        }

        Map<String, String> validated = validateAndSanitize(riskTags);
        if (validated.isEmpty()) {
            return "";
        }

        List<String> keys = new ArrayList<>(validated.keySet());
        Collections.sort(keys);

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < keys.size(); i++) {
            if (i > 0) {
                sb.append("|");
            }
            String key = keys.get(i);
            sb.append(key).append("=").append(validated.get(key));
        }
        return sb.toString();
    }

    private static String sanitizeKey(String key) {
        if (StringUtils.isBlank(key)) {
            return null;
        }

        key = StringUtils.trim(key);
        key = StringUtils.lowerCase(key);
        key = StringUtils.replacePattern(key, "[^a-z0-9_]", "_");

        if (key.length() > MAX_KEY_LENGTH) {
            key = StringUtils.substring(key, 0, MAX_KEY_LENGTH);
        }

        if (!VALID_KEY_PATTERN.matcher(key).matches()) {
            return null;
        }

        return key;
    }

    private static String sanitizeValue(String value) {
        if (StringUtils.isBlank(value)) {
            return null;
        }

        value = StringUtils.trim(value);

        if (!VALID_VALUE_PATTERN.matcher(value).matches()) {
            value = StringUtils.replacePattern(value, "[^\\x20-\\x7E\\u4e00-\\u9fa5]", "");
        }

        value = maskSensitiveData(value);

        if (value.length() > MAX_VALUE_LENGTH) {
            value = StringUtils.substring(value, 0, MAX_VALUE_LENGTH);
        }

        if (StringUtils.isBlank(value)) {
            return null;
        }

        return value;
    }

    private static String maskSensitiveData(String value) {
        if (StringUtils.isBlank(value)) {
            return value;
        }

        value = SENSITIVE_ID_CARD.matcher(value).replaceAll(mr -> {
            String id = mr.group();
            return id.substring(0, 6) + "********" + id.substring(14);
        });

        value = SENSITIVE_PHONE.matcher(value).replaceAll(mr -> {
            String phone = mr.group();
            return phone.substring(0, 3) + "****" + phone.substring(7);
        });

        value = SENSITIVE_BANK_CARD.matcher(value).replaceAll(mr -> {
            String card = mr.group();
            int len = card.length();
            return card.substring(0, 6) + StringUtils.repeat("*", len - 10) + card.substring(len - 4);
        });

        value = SENSITIVE_EMAIL.matcher(value).replaceAll(mr -> {
            String email = mr.group();
            int atIndex = email.indexOf('@');
            String user = email.substring(0, atIndex);
            String domain = email.substring(atIndex);
            if (user.length() <= 2) {
                return "**" + domain;
            }
            return user.charAt(0) + StringUtils.repeat("*", user.length() - 2) + user.charAt(user.length() - 1) + domain;
        });

        return value;
    }
}
