package com.iyzipay;

import org.apache.commons.lang3.builder.ToStringBuilder;

import java.math.BigDecimal;
import java.util.Map;

public class ToStringRequestBuilder extends ToStringBuilder {

    public ToStringRequestBuilder(Object object) {
        super(object, new ToStringRequestStyle());
    }

    @Override
    public ToStringBuilder append(String fieldName, Object obj) {
        if (obj != null && obj instanceof BigDecimal) {
            return super.append(fieldName, RequestFormatter.formatPrice((BigDecimal) obj));
        } else if (obj != null && obj instanceof Map) {
            return super.append(fieldName, RiskTagValidator.toSignatureString((Map<String, String>) obj));
        } else {
            return super.append(fieldName, obj);
        }
    }
}
