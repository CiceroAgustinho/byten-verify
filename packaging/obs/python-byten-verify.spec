#
# spec file for package python-byten-verify
#
# Copyright (c) 2026 Cicero Agustinho
#
# All modifications and additions to the file contributed by third parties
# remain the property of their copyright owners, unless otherwise agreed
# upon. The license for this file, and modifications and additions to the
# file, is the same license as for the pristine package itself (unless the
# license for the pristine package is not an Open Source License, in which
# case the license is the MIT License). An "Open Source License" is a
# license that conforms to the Open Source Definition (Version 1.9)
# published by the Open Source Initiative.
#
# Please submit bugfixes or comments via https://github.com/CiceroAgustinho/byten-verify/issues
#


%{?sle15_python_module_pythons}
Name:           python-byten-verify
Version:        1.1.0
Release:        0
Summary:        Local forensic triage of hash sameness, timestamp drift and check digits
License:        MIT
URL:            https://byten.com.br
Source0:        https://github.com/CiceroAgustinho/byten-verify/releases/download/v%{version}/byten_verify-%{version}.tar.gz
BuildRequires:  %{python_module base >= 3.10}
BuildRequires:  %{python_module pip}
BuildRequires:  %{python_module setuptools >= 77}
BuildRequires:  %{python_module wheel}
BuildRequires:  fdupes
BuildRequires:  python-rpm-macros
Requires(post): update-alternatives
Requires(postun): update-alternatives
BuildArch:      noarch
%python_subpackages

%description
byten-verify runs three checks used in the triage of digital evidence,
locally and without network access:

* sameness: computes cryptographic digests of files in streaming mode,
  compares them in constant time and reports the BYTEN:PC-001 outcome
  (RL-001, RL-002 or RL-003), optionally exporting a CASE/UCO 1.5.0
  JSON-LD graph;
* temporal: normalizes two ISO 8601 timestamps to UTC and applies the
  drift bands of rule BYTEN:TP-001 v4.1.0;
* check-doc: verifies modulo 10 and 11 check digits of Brazilian boleto
  lines, barcodes and NF-e access keys, including alphanumeric CNPJ.

Results are screening indications under articles 158-A to 158-F of the
Brazilian Code of Criminal Procedure and ISO/IEC 27037.

%prep
%autosetup -p1 -n byten_verify-%{version}

%build
%pyproject_wheel

%install
%pyproject_install
%python_clone -a %{buildroot}%{_bindir}/byten-verify
%python_expand %fdupes %{buildroot}%{$python_sitelib}

%check
%pyunittest discover -s tests -v

%post
%python_install_alternative byten-verify

%postun
%python_uninstall_alternative byten-verify

%files %{python_files}
%license LICENSE
%doc README.md CHANGELOG.md
%python_alternative %{_bindir}/byten-verify
%{python_sitelib}/byten_verify
%{python_sitelib}/byten_verify-%{version}.dist-info

%changelog
