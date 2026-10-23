<?php

declare(strict_types=1);

namespace Medas\JwtTokensTest\MockUps;

/**
 * Two fixed RSA key pairs for the tests, made once with openssl genpkey. Generating them during the run needs
 * openssl_pkey_new(), which fails on Windows unless OPENSSL_CONF points at an openssl.cnf.
 *
 * Test keys only: they are public, so never use them for anything else.
 */
final class TestKeys
{
    public const string A_PRIVATE
        = <<<'PEM'
        -----BEGIN PRIVATE KEY-----
        MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCpaA2QmzU77xzj
        DbNlVz3dXo0q3z0Xo0tNuRHYazW3/M7mXfAfjSqYnkbEF40Xw33rSdZzn5Hl4V3/
        cAjfLZ/4mqBK/Y9e6ct/MlvdEgG9yMZQSAyc60hLSwjhMMo6GDCBy/PswkRN9EFj
        247ppz1HI6P6yIo75wgR3//Ko+oNA2MR4m6uqxCwywp+BYo78T+A9ZkagsH4Y25H
        iBRk+X6TUYdkDRheUYM8VIFZBCDo+zp9HM3VF435dQM9ydbgAEeDn6K6oBIBOkYh
        Y7m49zzG0cEIny1XsXMGTyiqWUxl37vp0VgKOKzdf0iGEVJl/enLSNa+8LAt/c2h
        UnKXktuNAgMBAAECggEAIb3HF+KGDZgwV3vy25AvEwCiWuPoYeUlGkeuiX2/DxSU
        LBeRPGOMVKYPv75WHKHUGnFUPKbPcys6YuZwae1HM8eufgk3TWcBIGZKHEPaI3AS
        KcrT8kw9k7uP+vRSDxSi0rNp8+H0o1cvUAGa2yhzgNAVON3JBKndNlw4cSbJNwp+
        x2Nh3Qo4B+Y4Jbmzic1PyB5y+ly6YpEs5N1ITpnh941FEE/Ab/+yDr8SMmIrEEIi
        tfNRa2+er0Hr6zSABdqvJzw6roZq9HCs1xWkTejc938yp1ntQwK9wq1mZPj4t6C9
        mfJNxNdBabT3yhSIqMyXNQaNiDihxvkCfNOo1+pgmQKBgQDeJi83wL1UF86MnCzQ
        ZKxhywzkGOOp7zykk/l1Fg1MvR6zdQKZyPk615tn5WZ9p4B7Tw9CSSHtCFL4ovSu
        CdzDjLV+ZCSKl0rWUcQuxLNae42SMk8PGUJk7IwoaJN5i4oVL+dIdKb1txAtwz+a
        UD9kuypo5rx4Yjay105ro9IEWQKBgQDDOG3CPBrzYuB5oKPF+cn9kRK9D409/Srb
        r07DKUiV2WkHN6wzOrDYLgXRUxeKuP7v3+7V1jgt9tfG+G6xOdUHOWCC+u/RjMN8
        WQjszVyNqAhby/EJfaDg/qPe2HREt9F90mCP34aFliVpoS7pFXW4UkydOMFijY7b
        uGB0fk16VQKBgQCek2dVRxJfOvdITBt5TsP2svkqwdGR9qK1YKPLvsgTpVSLCdWn
        bVzrcgkPKyP0QmNmolLkIExFZZHExp4etg+Oz5ym8llbTRAw2QFP2T2mM1glqh/h
        SUipvml2VuAe/Uq+QQm6IPsln12/LQbz4qC+CRUG+N5EmOcu1p62G6TJUQKBgQCV
        jkJPvjorYQF1TEKLJay/7Ab9/c8HwU63FBtz2cm4uuECXX03levrAX8FePGdHdJ4
        tAZFnaJWXDe8P5CVhyeTLDqqvVFCKOON/KugtkcEYslcgeW7jpnUJGAoFY0lI+mC
        ycueDPECoB8zR/8nI4CW372/6L4GIUpjO2HxfN0gLQKBgBR8BwcQZB9R+WrI9C23
        F08IqIL5Wb7l1RmX2chDWr2VEwEQKEUVsmsm3S/jIsjMhSI0GCx/1h5bkf0ONes3
        Cgt3/y8VFKpJn1E85pAG54rlRDvT7burioGtmmvY8Tq9d1M9b/OhKb/K/iTv5x7g
        ywVWGOp0JTo1xp3ggahfzEFl
        -----END PRIVATE KEY-----
        PEM;

    public const string A_PUBLIC
        = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqWgNkJs1O+8c4w2zZVc9
        3V6NKt89F6NLTbkR2Gs1t/zO5l3wH40qmJ5GxBeNF8N960nWc5+R5eFd/3AI3y2f
        +JqgSv2PXunLfzJb3RIBvcjGUEgMnOtIS0sI4TDKOhgwgcvz7MJETfRBY9uO6ac9
        RyOj+siKO+cIEd//yqPqDQNjEeJurqsQsMsKfgWKO/E/gPWZGoLB+GNuR4gUZPl+
        k1GHZA0YXlGDPFSBWQQg6Ps6fRzN1ReN+XUDPcnW4ABHg5+iuqASATpGIWO5uPc8
        xtHBCJ8tV7FzBk8oqllMZd+76dFYCjis3X9IhhFSZf3py0jWvvCwLf3NoVJyl5Lb
        jQIDAQAB
        -----END PUBLIC KEY-----
        PEM;

    public const string B_PRIVATE
        = <<<'PEM'
        -----BEGIN PRIVATE KEY-----
        MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCWdl9dz+5+XBoI
        NaVr6Ln25WlHODQVBMoX/h5wB3n7Cd207T3Ebte8e3bOQEaUmO28bKoSKTJ0LKRm
        taUT8Mzqv1JtUJo4A81206h+sZi6Z2LemymlPXqm3eSblSsqD7IaG0J4RzRC/B3R
        UthGlFQ3Wb7V7+e0eyXyKmq3K3/oYIwrT4hwT17nbdTYW9UZo4kHenskpue6iBba
        9OVlXTarz72ROWfsEVyx9M8lYhcpP585sDKSVoMqSGzXhkrzxJTiewd9RJpvq83C
        PyQhDStuQIdgeFHh/EA+wvFhXZpRJ1KJugjDpuIDhtJhB+hQqQSZGSHo8iTTauB7
        RrwK8cbZAgMBAAECggEAA6L4yxureAJh3rDtPp5xYDZLRR1mpNtoxwutUKfdmuOy
        KB1T0Nuc+0FArdt/2TeZB2TY93dncMdjcdgSFVlMmp/lLh80mwX8gVK8T9ObDWZS
        TW8SopvJyx6x19DTKkEW3OqrwJx39uaBEf4enBYZsvzIUANsZkBTunar/aFfhg5F
        0otJ9K9vRHB8RMZcMHu+TbnK8eJrP0vyrNMpwZ0/rLfU31wllJUdlX77tq7L9iU7
        DPSV3S0EelqelDaeEi/0WhtIXPQRT5hvZOC8Mcv5RLCFwJsPxQNyQKTNHTe3lUey
        AETZPZrQzd9vyKK3aG+T15Kbcmx7tYvzrgseux/3AQKBgQDSPS9enhOjOotZP832
        rj5sgK7+0S5TrW/o7CsPakK2nylqr856B3tzCUIjSZ2elwsBHouJYO1jspebsv8K
        1fKIiWMN8pK6Eu3IB1js14FQ6XUb8LqRLEK+ZVhyF1kWI4QR5oDtJcNtaBGQdQDU
        /Xm98p06VJgzgylP0WTwRu+d3QKBgQC3NlmeMGR30SBt0QSpmKiKMCcs3PKTxh0I
        UBuFDBKIyDRJ9fCYcRRFCO3zWMahJWgkN6V/iN04IoDT6syzDp/cLTFvKQJRjExo
        bU16HEQ/QpDX3Dc6O6tnVGWwGBsDXuK44sM1FC6z2XrO1u/LtFF+YjWZMM6bpu/p
        jaGrueAzLQKBgE2TEgWBopFaKszVxDO/e30hxnBz0vpBRsfVTNY1SUSFWgzprfBN
        DnoV8nd+1FAOP5s8IBSi1TUyUsq6s2zWINXMi+Y7mXRbQ63JOEC8DBVE71dN7ilf
        AYmrb4U5pD+M/1BzkyLuCjw2aDS7V4E/vkoeWXGKgVaQkQ/IncwjAItpAoGBAKjw
        LdznBI1TQdLhTKpSAP9DfawppGjM4pJ6w5WAV0rXSRf19z+p7aXmoPumHaoUQx46
        TZn3Cv2rGx3NwalOT+wHpDC7IM8vTnlwaGOz0t5+M+9HuYkx4lBqi0XARJBsGyWe
        u5+jF5lxbYNywDUW9ZpTVtcGIU13tnumxLADuo+VAoGBAJVEdf1HZrqSe6CJpw5Z
        LlYiRhTjD4tu7tQTR+/J19wWWf7KfOO9LhwHsmHEeeRqPFr0rWl42HkRMFsoxHun
        kV31cogDLQK6r4xLP6MEWJ3oj3eZ1LcNgA4mz9SbOwsD0FqfeaexH11Ei/pVrxCW
        8fn0q8CBTW2txauRJxhMvADq
        -----END PRIVATE KEY-----
        PEM;

    public const string B_PUBLIC
        = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlnZfXc/uflwaCDWla+i5
        9uVpRzg0FQTKF/4ecAd5+wndtO09xG7XvHt2zkBGlJjtvGyqEikydCykZrWlE/DM
        6r9SbVCaOAPNdtOofrGYumdi3psppT16pt3km5UrKg+yGhtCeEc0Qvwd0VLYRpRU
        N1m+1e/ntHsl8ipqtyt/6GCMK0+IcE9e523U2FvVGaOJB3p7JKbnuogW2vTlZV02
        q8+9kTln7BFcsfTPJWIXKT+fObAyklaDKkhs14ZK88SU4nsHfUSab6vNwj8kIQ0r
        bkCHYHhR4fxAPsLxYV2aUSdSiboIw6biA4bSYQfoUKkEmRkh6PIk02rge0a8CvHG
        2QIDAQAB
        -----END PUBLIC KEY-----
        PEM;
}
