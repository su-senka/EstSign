using System.Text;
using System.Xml;
using EstSign.Core.Xades;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Canonicalizing a node cloned out of its document could in theory lose inherited namespace
/// declarations and change the digest. Copying them down by hand made no difference on any
/// fixture, ImportNode(deep: true) keeps them.
///
/// So there's no copy-down step in Core, and this pins the behavior against the real Canonicalizer and the
/// pinned System.Security.Cryptography.Xml. If a package bump changes it, this fails instead of a
/// signature going silently wrong.
/// </summary>
public class CanonicalizationRegressionTests
{
    private const string DsNs = "http://www.w3.org/2000/09/xmldsig#";
    private const string AsicNs = "http://uri.etsi.org/02918/v1.2.1#";

    [Fact]
    public void CanonicalizingDetachedSignedInfo_ClonedViaImportNode_IncludesAncestorNamespaceDeclarations()
    {
        // Like the real thing: ds: and asic: are declared on ancestors, not on SignedInfo.
        var xml =
            $"""<asic:XAdESSignatures xmlns:asic="{AsicNs}"><ds:Signature xmlns:ds="{DsNs}" Id="sig-1">""" +
            """<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>""" +
            """<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/></ds:SignedInfo>""" +
            """</ds:Signature></asic:XAdESSignatures>""";

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(xml);
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("ds", DsNs);
        var signedInfo = (XmlElement)doc.SelectSingleNode("//ds:SignedInfo", nsm)!;

        // Neither namespace is declared on the node we detach.
        Assert.DoesNotContain(signedInfo.Attributes.Cast<XmlAttribute>(), a => a.Prefix == "xmlns" || a.Name == "xmlns");

        var canonicalBytes = Canonicalizer.Canonicalize(signedInfo, XadesConstants.Algorithms.ExcC14N);
        var canonicalXml = Encoding.UTF8.GetString(canonicalBytes);

        Assert.Contains($"xmlns:ds=\"{DsNs}\"", canonicalXml);
        // asic: isn't used inside SignedInfo, so exclusive C14N leaves it out.
        Assert.DoesNotContain(AsicNs, canonicalXml);
    }
}
