package com.iyzipay;

import java.util.LinkedHashMap;
import java.util.Map;

public class Request {

    private String locale;
    private String conversationId;
    private Map<String, String> riskTags;

    public String getLocale() {
        return locale;
    }

    public void setLocale(String locale) {
        this.locale = locale;
    }

    public String getConversationId() {
        return conversationId;
    }

    public void setConversationId(String conversationId) {
        this.conversationId = conversationId;
    }

    public Map<String, String> getRiskTags() {
        return riskTags;
    }

    public void setRiskTags(Map<String, String> riskTags) {
        this.riskTags = RiskTagValidator.validateAndSanitize(riskTags);
    }

    public void addRiskTag(String key, String value) {
        if (this.riskTags == null) {
            this.riskTags = new LinkedHashMap<>();
        }
        Map<String, String> singleEntry = new LinkedHashMap<>();
        singleEntry.put(key, value);
        Map<String, String> validated = RiskTagValidator.validateAndSanitize(singleEntry);
        this.riskTags.putAll(validated);
    }

    @Override
    public String toString() {
        return new ToStringRequestBuilder(this)
                .append("locale", locale)
                .append("conversationId", conversationId)
                .append("riskTags", riskTags)
                .toString();
    }
}
