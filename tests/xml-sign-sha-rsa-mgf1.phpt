--TEST--
Signature RSA SHA256 MGF1
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

define('FILE_BASIC_DOC', dirname(__FILE__) . '/basic-doc.xml');
define('FILE_KEY_PRIV', dirname(__FILE__) . '/privkey.pem');
define('FILE_CERT', dirname(__FILE__) . '/mycert.pem');

function signAndVerify($signAlgo) {
    $doc = new DOMDocument();
    $doc->load(FILE_BASIC_DOC);

    $objKeyPriv = new XMLSecurityKey($signAlgo, array('type'=>'private'));
    $objKeyPriv->loadKey(FILE_KEY_PRIV, TRUE);

    $objDSig = new XMLSecurityDSig();
    $objDSig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $objDSig->addReference(
        $doc,
        XMLSecurityDSig::SHA256,
        array('http://www.w3.org/2000/09/xmldsig#enveloped-signature'),
        array('id_name' => '')
    );
    $objDSig->sign($objKeyPriv);
    $objDSig->add509Cert(file_get_contents(FILE_CERT));
    $objDSig->appendSignature($doc->documentElement);

    $objDSig = new XMLSecurityDSig();
    $sig = $objDSig->locateSignature($doc);
    $objDSig->canonicalizeSignedInfo();
    $objDSig->validateReference();

    $objKeyPub = new XMLSecurityKey($signAlgo, array('type'=>'public'));
    $objKeyPub->loadKey(FILE_CERT, TRUE, TRUE);
    XMLSecEnc::staticLocateKeyInfo($objKeyPub, $sig);

    $verify = $objDSig->verify($objKeyPub);
    if ($verify !== 1) {
        echo "FAILED\n";
    }
}

signAndVerify(XMLSecurityKey::RSA_SHA256_MGF1);
signAndVerify(XMLSecurityKey::SHA256_RSA_MGF1);

echo "DONE\n";
?>
--EXPECTF--
DONE
